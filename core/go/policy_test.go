package tsapprove_test

// Tests for the Dafny-verified admission policy (P3) through the generated Go
// package: admit only for a non-self, non-routed peer with the granted role and
// an allowed principal; deny by default.

import (
	"testing"

	"Policy"
	"dafny"
)

func peer(login, stable string, tags []string, role string, isSelf, isRouted bool) Policy.Peer {
	tagVals := make([]interface{}, len(tags))
	for i, t := range tags {
		tagVals[i] = dafny.SeqOfString(t)
	}
	var r Policy.Role
	if role == "" {
		r = Policy.Companion_Role_.Create_NoRole_()
	} else {
		r = Policy.Companion_Role_.Create_Role_(dafny.SeqOfString(role))
	}
	return Policy.Companion_Peer_.Create_Peer_(
		dafny.SeqOfString(login), dafny.SeqOfString(stable),
		dafny.SetOf(tagVals...), r, isSelf, isRouted)
}

func policy(role string, identities, tags, devices []string) Policy.Policy {
	strs := func(xs []string) []interface{} {
		out := make([]interface{}, len(xs))
		for i, x := range xs {
			out[i] = dafny.SeqOfString(x)
		}
		return out
	}
	return Policy.Companion_Policy_.Create_Policy_(
		dafny.SeqOfString(role),
		dafny.SetOf(strs(identities)...),
		dafny.SetOf(strs(tags)...),
		dafny.SetOf(strs(devices)...))
}

func authorize(p Policy.Peer, pol Policy.Policy) Policy.AuthResult {
	return Policy.Companion_Default___.Authorize(p, pol)
}

func TestAuthorizeAdmitsByIdentity(t *testing.T) {
	r := authorize(peer("alice", "node-1", nil, "approver", false, false),
		policy("approver", []string{"alice"}, nil, nil))
	if !r.Is_Admitted() {
		t.Fatalf("expected Admitted, got %s", r.String())
	}
}

func TestAuthorizeAdmitsByTag(t *testing.T) {
	r := authorize(peer("", "node-1", []string{"tag:laptop"}, "approver", false, false),
		policy("approver", nil, []string{"tag:laptop"}, nil))
	if !r.Is_Admitted() {
		t.Fatalf("expected Admitted, got %s", r.String())
	}
}

func TestAuthorizeAdmitsByDevice(t *testing.T) {
	r := authorize(peer("", "node-9", nil, "approver", false, false),
		policy("approver", nil, nil, []string{"node-9"}))
	if !r.Is_Admitted() {
		t.Fatalf("expected Admitted, got %s", r.String())
	}
}

func TestAuthorizeRejectsSelf(t *testing.T) {
	r := authorize(peer("alice", "node-1", nil, "approver", true, false),
		policy("approver", []string{"alice"}, nil, nil))
	if !r.Is_Denied() || !r.Dtor_kind().Is_SelfConnection() {
		t.Fatalf("expected SelfConnection, got %s", r.String())
	}
}

func TestAuthorizeRejectsRouted(t *testing.T) {
	r := authorize(peer("alice", "node-1", nil, "approver", false, true),
		policy("approver", []string{"alice"}, nil, nil))
	if !r.Is_Denied() || !r.Dtor_kind().Is_RoutedTraffic() {
		t.Fatalf("expected RoutedTraffic, got %s", r.String())
	}
}

func TestAuthorizeRejectsMissingRole(t *testing.T) {
	r := authorize(peer("alice", "node-1", nil, "observer", false, false),
		policy("approver", []string{"alice"}, nil, nil))
	if !r.Is_Denied() || !r.Dtor_kind().Is_MissingCapability() {
		t.Fatalf("expected MissingCapability, got %s", r.String())
	}
}

func TestAuthorizeRejectsUnlistedPrincipal(t *testing.T) {
	r := authorize(peer("mallory", "node-x", nil, "approver", false, false),
		policy("approver", []string{"alice"}, nil, nil))
	if !r.Is_Denied() || !r.Dtor_kind().Is_NotAdmitted() {
		t.Fatalf("expected NotAdmitted, got %s", r.String())
	}
}

func TestAuthorizeEmptyPolicyDeniesAll(t *testing.T) {
	for _, p := range []Policy.Peer{
		peer("alice", "node-1", []string{"tag:laptop"}, "approver", false, false),
		peer("", "", nil, "", false, false),
	} {
		if authorize(p, policy("approver", nil, nil, nil)).Is_Admitted() {
			t.Fatalf("empty policy admitted %s", p.String())
		}
	}
}
