package tsapprove_test

// Tests for the Dafny-verified state machine (P2, P4; S1–S5) through the
// generated Go package.

import (
	"testing"

	"State"
	"dafny"
)

func mkStore(records map[string]State.Record, creds map[string]dafny.Sequence) State.Store {
	rb := dafny.NewMapBuilder()
	for k, v := range records {
		rb.Add(seqNat([]byte(k)), v)
	}
	cb := dafny.NewMapBuilder()
	for k, v := range creds {
		cb.Add(seqNat([]byte(k)), v)
	}
	return State.Companion_Store_.Create_Store_(rb.ToMap(), cb.ToMap())
}

func pendingRecord(challenge string, expires int64) State.Record {
	return State.Companion_Record_.Create_Record_(
		seqNat([]byte(challenge)), dafny.IntOfInt64(expires),
		State.Companion_Status_.Create_Pending_())
}

func decide(s State.Store, id, cred, identity, challenge string, now int64) State.Decision {
	return State.Companion_Default___.Decide(s,
		seqNat([]byte(id)), seqNat([]byte(cred)),
		seqNat([]byte(identity)), seqNat([]byte(challenge)),
		dafny.IntOfInt64(now))
}

// baseStore: record "a" pending, challenge "h", deadline 100; credential "c"
// bound to "alice".
func baseStore() State.Store {
	return mkStore(
		map[string]State.Record{"a": pendingRecord("h", 100)},
		map[string]dafny.Sequence{"c": seqNat([]byte("alice"))},
	)
}

func TestDecideExecutesValidApproval(t *testing.T) {
	d := decide(baseStore(), "a", "c", "alice", "h", 50)
	if !d.Is_Execute() {
		t.Fatalf("expected Execute, got %s", d.String())
	}
}

func TestDecideRejectsAfterExpiry(t *testing.T) {
	d := decide(baseStore(), "a", "c", "alice", "h", 101)
	if !d.Is_Reject() || !d.Dtor_kind().Is_ExpiredRecord() {
		t.Fatalf("expected ExpiredRecord, got %s", d.String())
	}
}

func TestDecideRejectsWrongChallenge(t *testing.T) {
	d := decide(baseStore(), "a", "c", "alice", "other", 50)
	if !d.Is_Reject() || !d.Dtor_kind().Is_ChallengeMismatch() {
		t.Fatalf("expected ChallengeMismatch, got %s", d.String())
	}
}

func TestDecideRejectsUnknownCredential(t *testing.T) {
	d := decide(baseStore(), "a", "nope", "alice", "h", 50)
	if !d.Is_Reject() || !d.Dtor_kind().Is_UnknownCredential() {
		t.Fatalf("expected UnknownCredential, got %s", d.String())
	}
}

func TestDecideRejectsIdentityMismatch(t *testing.T) {
	d := decide(baseStore(), "a", "c", "bob", "h", 50)
	if !d.Is_Reject() || !d.Dtor_kind().Is_IdentityMismatch() {
		t.Fatalf("expected IdentityMismatch, got %s", d.String())
	}
}

func TestDecideRejectsUnknownPending(t *testing.T) {
	d := decide(baseStore(), "missing", "c", "alice", "h", 50)
	if !d.Is_Reject() || !d.Dtor_kind().Is_NoSuchPending() {
		t.Fatalf("expected NoSuchPending, got %s", d.String())
	}
}

func TestDecideRejectsConsumedAndDenied(t *testing.T) {
	s := mkStore(
		map[string]State.Record{
			"a": State.Companion_Record_.Create_Record_(seqNat([]byte("h")),
				dafny.IntOfInt64(100), State.Companion_Status_.Create_Consumed_()),
			"b": State.Companion_Record_.Create_Record_(seqNat([]byte("h")),
				dafny.IntOfInt64(100), State.Companion_Status_.Create_Denied_()),
		},
		map[string]dafny.Sequence{"c": seqNat([]byte("alice"))},
	)
	if d := decide(s, "a", "c", "alice", "h", 50); !d.Is_Reject() || !d.Dtor_kind().Is_AlreadyConsumed() {
		t.Fatalf("expected AlreadyConsumed, got %s", d.String())
	}
	if d := decide(s, "b", "c", "alice", "h", 50); !d.Is_Reject() || !d.Dtor_kind().Is_AlreadyDenied() {
		t.Fatalf("expected AlreadyDenied, got %s", d.String())
	}
}

func TestConsumeIsIdempotent(t *testing.T) {
	s := baseStore()
	once := State.Companion_Default___.Consume(s, seqNat([]byte("a")))
	twice := State.Companion_Default___.Consume(once, seqNat([]byte("a")))
	if !twice.Equals(once) {
		t.Fatal("Consume is not idempotent")
	}
	if !once.Dtor_records().Get(seqNat([]byte("a"))).(State.Record).Dtor_status().Is_Consumed() {
		t.Fatal("Consume did not mark the record consumed")
	}
}

func TestConsumeOnlyTouchesTarget(t *testing.T) {
	s := mkStore(
		map[string]State.Record{
			"a": pendingRecord("ha", 100),
			"b": pendingRecord("hb", 100),
		},
		map[string]dafny.Sequence{"c": seqNat([]byte("alice"))},
	)
	out := State.Companion_Default___.Consume(s, seqNat([]byte("a")))
	if !out.Dtor_records().Get(seqNat([]byte("b"))).(State.Record).Equals(s.Dtor_records().Get(seqNat([]byte("b"))).(State.Record)) {
		t.Fatal("Consume altered an unrelated record")
	}
	if !out.Dtor_records().Get(seqNat([]byte("a"))).(State.Record).Dtor_status().Is_Consumed() {
		t.Fatal("Consume did not mark the target consumed")
	}
}
