package tracecheck

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// scenario is the abstract behavior used by the integration test as well:
// bootstrap-enroll c1 for alice from device dev-a, submit/approve/execute
// id0, submit id1 and let it expire, submit id2 and deny it.
func scenarioEvents() []Event {
	const t0 = 1700000000
	return []Event{
		{Seq: 0, Event: "bootstrap_begin", Now: t0, Identity: "alice"},
		{Seq: 1, Event: "bootstrap_claim", Now: t0, Identity: "alice", Device: "dev-a", ClaimVerified: true},
		{Seq: 2, Event: "bootstrap_finish", Now: t0, Cred: "cred-a", Identity: "alice", Device: "dev-a"},
		{Seq: 3, Event: "authorize", Now: t0, Identity: "alice"},
		{Seq: 4, Event: "submit", Now: t0, ID: "id-a", Challenge: "ch-a", Expires: t0 + TTL},
		{Seq: 5, Event: "verified", Now: t0, ID: "id-a", Cred: "cred-a", Device: "dev-a", Challenge: "ch-a"},
		{Seq: 6, Event: "approve", Now: t0, ID: "id-a", Cred: "cred-a", Identity: "alice", Device: "dev-a", Challenge: "ch-a"},
		{Seq: 7, Event: "execute", Now: t0, ID: "id-a"},
		{Seq: 6, Event: "submit", Now: t0, ID: "id-b", Challenge: "ch-b", Expires: t0 + TTL},
		{Seq: 7, Event: "expire", Now: t0 + 5, ID: "id-b"},
		{Seq: 8, Event: "submit", Now: t0 + 5, ID: "id-c", Challenge: "ch-c", Expires: t0 + 8},
		{Seq: 9, Event: "deny", Now: t0 + 5, ID: "id-c", Identity: "alice", Device: "dev-a"},
	}
}

func TestReplayRequiresObservedAdmission(t *testing.T) {
	events := scenarioEvents()
	// A successful approval cannot be used to invent a missing admission fact.
	filtered := make([]Event, 0, len(events))
	for _, ev := range events {
		if ev.Event != "authorize" {
			filtered = append(filtered, ev)
		}
	}
	if _, err := Replay(filtered); err == nil {
		t.Fatal("Replay accepted approval without an independently observed admission")
	}
}

func TestReplayRejectsClockBeyondBound(t *testing.T) {
	events := []Event{{Event: "submit", Now: 1700000000, ID: "id-a", Challenge: "ch-a", Expires: 1700000003},
		{Event: "deny", Now: 1700000000 + MaxNow + 1, ID: "id-a"}}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay silently capped an observed timestamp beyond the model horizon")
	}
}

func TestReplayRejectsForgedBootstrapClaim(t *testing.T) {
	events := []Event{
		{Event: "bootstrap_begin", Now: 1700000000, Expires: 1700000003},
		{Event: "bootstrap_claim", Now: 1700000001, Expires: 1700000003, Identity: "alice", Device: "dev-a", Key: "wrong"},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted bootstrap claim without matching observed key")
	}
}

func TestReplayScenario(t *testing.T) {
	states, err := Replay(scenarioEvents())
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	last := states[len(states)-1]
	if !last.Consumed[0] || !last.Executed[0] {
		t.Fatalf("id0 was not consumed and executed: %+v", last)
	}
	if last.Records[1] != "expired" {
		t.Fatalf("id1 = %q, want expired", last.Records[1])
	}
	if last.Records[2] != "denied" {
		t.Fatalf("id2 = %q, want denied", last.Records[2])
	}
	if !last.Creds["c1"] || last.BoundIdentity["c1"] != "alice" || last.BoundDevice["c1"] != "d1" || last.EnrolledVia["c1"] != "bootstrap-open" || !last.Sealed {
		t.Fatalf("enrollment shadow is wrong: %+v", last)
	}
	if last.AuditLen != 4 { // approve, execute, expire, deny
		t.Fatalf("auditLen = %d, want 4", last.AuditLen)
	}
	if !last.Consumed[0] || !last.PrevConsumed[0] {
		t.Fatal("prevConsumed is not the pre-action consumed set")
	}
	// TSA-07 shadows: every decision and execution is audited, the approval
	// consumed a live verification, and the execution spawned the statement's
	// executable as root within its spawn deadline.
	for _, id := range []int{0, 1, 2} {
		if !last.Audited[id] {
			t.Fatalf("id %d is not audited", id)
		}
	}
	if !last.ApprovedVerified[0] || len(last.LiveVerify) != 0 {
		t.Fatal("the approval did not consume the live verification")
	}
	if last.SpawnedBy[0] != "root" || last.SpawnedRef[0] != "e0" || last.ExecRefOf[0] != "e0" {
		t.Fatalf("execution shadow is wrong: %+v", last)
	}
	if last.SpawnDeadlineOf[0] != 2 || last.ExecutedAt[0] > last.SpawnDeadlineOf[0] {
		t.Fatalf("spawn deadline is wrong: %+v", last)
	}
	if !last.ClaimKeyOK || !last.ClaimFresh || last.ClaimIdentity != "alice" || last.ClaimDevice != "d1" {
		t.Fatalf("bootstrap claim shadow is wrong: %+v", last)
	}
	if last.ClaimsIssued != 1 {
		t.Fatalf("claimsIssued = %d, want exactly one claim", last.ClaimsIssued)
	}
}

func TestReplayRejectsUnverifiedApprove(t *testing.T) {
	events := []Event{
		{Event: "enroll_begin", Now: 0, Identity: "alice"},
		{Event: "enroll", Now: 0, Cred: "cred-a", Identity: "alice", Device: "dev-a"},
		{Event: "authorize", Now: 0, Identity: "alice"},
		{Event: "submit", Now: 0, ID: "id-a", Challenge: "ch-a", Expires: 3},
		{Event: "approve", Now: 0, ID: "id-a", Cred: "cred-a", Identity: "alice", Device: "dev-a", Challenge: "ch-a"},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted an approval with no verified assertion")
	}
}

func TestReplayRejectsApproveCredentialMismatch(t *testing.T) {
	const t0 = 1700000000
	events := []Event{
		{Event: "enroll_begin", Now: t0, Identity: "alice"},
		{Event: "enroll", Now: t0, Cred: "cred-a", Identity: "alice", Device: "dev-a"},
		{Event: "enroll", Now: t0, Cred: "cred-b", Identity: "bob", Device: "dev-a"},
		{Event: "authorize", Now: t0, Identity: "alice"},
		{Event: "authorize", Now: t0, Identity: "bob"},
		{Event: "submit", Now: t0, ID: "id-a", Challenge: "ch-a", Expires: t0 + TTL},
		{Event: "verified", Now: t0, ID: "id-a", Cred: "cred-a", Device: "dev-a", Challenge: "ch-a"},
		{Event: "approve", Now: t0, ID: "id-a", Cred: "cred-b", Identity: "bob", Device: "dev-a", Challenge: "ch-a"},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted a decision by a credential that never verified")
	}
}

func TestReplayRejectsSpawnDeadlineMiss(t *testing.T) {
	const t0 = 1700000000
	events := append(scenarioEvents()[:7],
		Event{Event: "execute", Now: t0 + 3, ID: "id-a", Executable: "/bin/true"},
	)
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted an execution past its spawn deadline")
	}
}

func TestReplayRejectsExecRefMismatch(t *testing.T) {
	const t0 = 1700000000
	events := append(scenarioEvents()[:7],
		Event{Event: "execute", Now: t0, ID: "id-a", Executable: "/usr/bin/other"},
	)
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted an execution of a different executable than the statement named")
	}
}

func TestReplayRejectsClaimPairMismatch(t *testing.T) {
	const t0 = 1700000000
	events := []Event{
		{Event: "bootstrap_begin", Now: t0},
		{Event: "bootstrap_claim", Now: t0, Identity: "alice", Device: "dev-a", ClaimVerified: true},
		{Event: "bootstrap_finish", Now: t0, Cred: "cred-a", Identity: "bob", Device: "dev-a"},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted a bootstrap enrollment for a pair that never claimed")
	}
}

func TestReplayRejectsExpiredClaim(t *testing.T) {
	const t0 = 1700000000
	events := []Event{
		{Event: "bootstrap_begin", Now: t0, Expires: t0 + 300},
		{Event: "bootstrap_claim", Now: t0 + 5, Expires: t0 + 3, Identity: "alice", Device: "dev-a", ClaimVerified: true},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted a bootstrap claim after the observed window deadline")
	}
}

func TestReplayRejectsSecondClaim(t *testing.T) {
	const t0 = 1700000000
	events := []Event{
		{Event: "bootstrap_begin", Now: t0},
		{Event: "bootstrap_claim", Now: t0, Identity: "alice", Device: "dev-a", ClaimVerified: true},
		{Event: "bootstrap_claim", Now: t0, Identity: "bob", Device: "dev-b", ClaimVerified: true},
	}
	if _, err := Replay(events); err == nil {
		t.Fatal("Replay accepted a second claim on the same window")
	}
}

func TestReplayRejectsImpossibleOrder(t *testing.T) {
	cases := [][]Event{
		{{Event: "approve", Now: 0, ID: "x", Cred: "c", Identity: "alice", Challenge: "h"}},
		{
			{Event: "enroll_begin", Now: 0, Identity: "alice"},
			{Event: "submit", Now: 0, ID: "x", Challenge: "h"},
			{Event: "expire", Now: 1, ID: "x"}, // not past the deadline yet
		},
		{
			{Event: "enroll_begin", Now: 0, Identity: "alice"},
			{Event: "submit", Now: 0, ID: "x", Challenge: "h"},
			{Event: "approve", Now: 0, ID: "x", Cred: "c", Identity: "alice", Challenge: "h"}, // no enrolled cred
		},
	}
	for i, events := range cases {
		if _, err := Replay(events); err == nil {
			t.Errorf("case %d: impossible trace was accepted", i)
		}
	}
}

func TestDumpForManualCheck(t *testing.T) {
	dir := os.Getenv("TSAPPROVE_DUMP_DIR")
	if dir == "" {
		t.Skip("set TSAPPROVE_DUMP_DIR to dump TraceCheck.tla")
	}
	states, actions, err := ReplaySteps(scenarioEvents())
	if err != nil {
		t.Fatal(err)
	}
	mod, err := RenderTLA(states, actions)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "TraceCheck.tla"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d states)", filepath.Join(dir, "TraceCheck.tla"), len(states))
}

func TestRenderTLA(t *testing.T) {
	states, actions, err := ReplaySteps(scenarioEvents())
	if err != nil {
		t.Fatal(err)
	}
	mod, err := RenderTLA(states, actions)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"---- MODULE TraceCheck ----", "EXTENDS tsapprove", "VARIABLE", "@type: Int", "  pos",
		"Init ==", "/\\ init", "/\\ records = State1_records",
		"Next ==", "/\\ approve(0)", "/\\ verifyAssertion(0, \"c1\", \"h0\", \"d1\")", "/\\ pos' = 2", "/\\ records' = State2_records",
		"End ==", "/\\ inv_s1", "/\\ inv_s9", "/\\ inv_audit_append", "State1_records ==", "State1_now ==", "State2_records ==",
	} {
		if !strings.Contains(mod, want) {
			t.Errorf("rendered module lacks %q", want)
		}
	}
	if got := strings.Count(mod, "\\/ /\\ pos = "); got != len(states) {
		t.Errorf("got %d Next branches, want %d", got, len(states))
	}
}

// TestReplayCloneWarningIsNoOp pins the TSA-11 trace contract: a
// clone_warning line is diagnostic evidence only.  It replays as no model
// transition (the signature counter is outside the Quint model) and leaves
// the modelled audit length alone, exactly like approve_rejected.
func TestReplayCloneWarningIsNoOp(t *testing.T) {
	base := scenarioEvents()
	withWarning := make([]Event, 0, len(base)+1)
	withWarning = append(withWarning, base[:4]...)
	withWarning = append(withWarning, Event{
		Seq: 100, Event: "clone_warning", Now: base[4].Now,
		ID: base[4].ID, Cred: base[4].Cred, Identity: "alice", Device: "dev-a",
	})
	withWarning = append(withWarning, base[4:]...)

	states, err := Replay(withWarning)
	if err != nil {
		t.Fatalf("replay with a clone_warning: %v", err)
	}
	plain, err := Replay(base)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !reflect.DeepEqual(states[len(states)-1], plain[len(plain)-1]) {
		t.Fatalf("clone_warning changed the model state:\n%+v\n%+v",
			states[len(states)-1], plain[len(plain)-1])
	}
	if got := states[len(states)-1].AuditLen; got != 4 {
		t.Fatalf("auditLen = %d, want 4 (a CloneWarning is not a modelled audit append)", got)
	}
}
