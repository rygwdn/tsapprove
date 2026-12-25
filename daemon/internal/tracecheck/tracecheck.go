// Package tracecheck replays the daemon's NDJSON event trace as an abstract
// behavior of the Quint model in spec/tsapprove.qnt, and renders a TLA+ module
// that Apalache can check against the compiled model.
//
// The abstraction is deliberately bounded to the model's scope: ids {0,1,2},
// creds {c1,c2}, identities {alice,bob}, devices {d1,d2}, hashes {h0,h1,h2},
// executables {e0,e1}, clock 0..MAX_NOW.  A trace that needs more distinct
// values, or a clock beyond MAX_NOW for an action that depends on it, is a
// conversion error rather than a silent mismatch.
//
// Replay consumes only independently observed facts:
//   - an `authorize` trace event (the daemon's admission check succeeded) is
//     the only way `policy` grows — a successful approve never synthesizes one;
//   - an approve consumes the credential/device/challenge of a prior
//     `verified` event (the daemon's FinishLogin), never of itself;
//   - observed deadlines (submit expires, bootstrap window expiry, the spawn
//     deadline stamped at approval) are checked, never ignored or clamped.
package tracecheck

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	TTL      = 3  // record deadline, in steps (model: TTL)
	MaxNow   = 10 // clock horizon (model: MAX_NOW)
	BootTTL  = 3  // bootstrap window, in steps (model: BOOTSTRAP_TTL)
	SpawnTTL = 2  // spawn deadline after approval (model: SPAWN_TTL)
)

var (
	modelIDs      = []int{0, 1, 2}
	modelCreds    = []string{"c1", "c2"}
	modelHashes   = []string{"h0", "h1", "h2"}
	modelIdenties = []string{"alice", "bob"}
	modelDevices  = []string{"d1", "d2"}
	modelExes     = []string{"e0", "e1"}
)

// Event is one daemon trace line.
type Event struct {
	Seq           int    `json:"seq"`
	Event         string `json:"event"`
	Now           int64  `json:"now"`
	ID            string `json:"id"`
	Cred          string `json:"cred"`
	Identity      string `json:"identity"`
	Device        string `json:"device"`
	Challenge     string `json:"challenge"`
	Key           string `json:"key"` // never trusted; the key itself is not a trace fact
	ClaimVerified bool   `json:"claim_verified"`
	Principal     string `json:"principal"`
	Executable    string `json:"executable"`
	Expires       int64  `json:"expires"`
	Exit          *int   `json:"exit"`
	TimedOut      bool   `json:"timed_out"`
	Reason        string `json:"reason"`
}

// ParseEvents reads NDJSON trace lines.
func ParseEvents(data []byte) ([]Event, error) {
	var out []Event
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("trace line %d: %w", i+1, err)
		}
		out = append(out, ev)
	}
	return out, nil
}

// ModelState mirrors the variables of spec/tsapprove.qnt.
type ModelState struct {
	Records           map[int]string
	Consumed          map[int]bool
	Now               int
	Creds             map[string]bool
	Policy            map[string]bool
	BoundIdentity     map[string]string
	BoundDevice       map[string]string
	Executed          map[int]bool
	AuditLen          int
	EnrollWindowOpen  bool
	BootstrapOpen     bool
	Sealed            bool
	ChallengeOf       map[int]string
	ExpiresOf         map[int]int
	ApprovedChallenge map[int]string
	ApprovedBy        map[int]string
	ApprovedDevice    map[int]string
	Approvals         map[int]int
	ExecutedAt        map[int]int
	EnrolledVia       map[string]string
	PrevConsumed      map[int]bool
	PrevAuditLen      int
	// TSA-07 hardening state (mirrors spec/tsapprove.qnt).
	ExecRefOf         map[int]string
	WindowOpenedBy    string
	BootstrapBy       string
	BootstrapKey      string
	BootstrapExpires  int
	ClaimIdentity     string
	ClaimDevice       string
	ClaimKeyOK        bool
	ClaimFresh        bool
	ClaimsIssued      int
	BootstrapCred     string
	VerifiedChallenge map[int]string
	SpawnAudited      map[int]bool
	LiveVerify        map[int]bool
	VerifiedBy        map[int]string
	VerifiedDevice    map[int]string
	ApprovedVerified  map[int]bool
	SpawnDeadlineOf   map[int]int
	SpawnedBy         map[int]string
	SpawnedRef        map[int]string
	Audited           map[int]bool
}

func NewState() ModelState {
	return ModelState{
		Records: map[int]string{}, Consumed: map[int]bool{},
		Creds: map[string]bool{}, Policy: map[string]bool{},
		BoundIdentity: map[string]string{}, BoundDevice: map[string]string{},
		Executed:    map[int]bool{},
		ChallengeOf: map[int]string{}, ExpiresOf: map[int]int{},
		ApprovedChallenge: map[int]string{}, ApprovedBy: map[int]string{},
		ApprovedDevice: map[int]string{},
		Approvals:      map[int]int{}, ExecutedAt: map[int]int{},
		EnrolledVia: map[string]string{}, PrevConsumed: map[int]bool{},
		ExecRefOf:         map[int]string{},
		LiveVerify:        map[int]bool{},
		VerifiedBy:        map[int]string{},
		VerifiedDevice:    map[int]string{},
		ApprovedVerified:  map[int]bool{},
		SpawnDeadlineOf:   map[int]int{},
		SpawnedBy:         map[int]string{},
		SpawnedRef:        map[int]string{},
		Audited:           map[int]bool{},
		VerifiedChallenge: map[int]string{},
		SpawnAudited:      map[int]bool{},
	}
}

func cloneState(s ModelState) ModelState {
	c := s
	c.Records = cloneMap(s.Records)
	c.Consumed = cloneMap(s.Consumed)
	c.Creds = cloneMap(s.Creds)
	c.Policy = cloneMap(s.Policy)
	c.BoundIdentity = cloneMap(s.BoundIdentity)
	c.BoundDevice = cloneMap(s.BoundDevice)
	c.Executed = cloneMap(s.Executed)
	c.ChallengeOf = cloneMap(s.ChallengeOf)
	c.ExpiresOf = cloneMap(s.ExpiresOf)
	c.ApprovedChallenge = cloneMap(s.ApprovedChallenge)
	c.ApprovedBy = cloneMap(s.ApprovedBy)
	c.ApprovedDevice = cloneMap(s.ApprovedDevice)
	c.Approvals = cloneMap(s.Approvals)
	c.ExecutedAt = cloneMap(s.ExecutedAt)
	c.EnrolledVia = cloneMap(s.EnrolledVia)
	c.PrevConsumed = cloneMap(s.PrevConsumed)
	c.ExecRefOf = cloneMap(s.ExecRefOf)
	c.LiveVerify = cloneMap(s.LiveVerify)
	c.VerifiedBy = cloneMap(s.VerifiedBy)
	c.VerifiedDevice = cloneMap(s.VerifiedDevice)
	c.ApprovedVerified = cloneMap(s.ApprovedVerified)
	c.SpawnDeadlineOf = cloneMap(s.SpawnDeadlineOf)
	c.SpawnedBy = cloneMap(s.SpawnedBy)
	c.SpawnedRef = cloneMap(s.SpawnedRef)
	c.Audited = cloneMap(s.Audited)
	c.VerifiedChallenge = cloneMap(s.VerifiedChallenge)
	c.SpawnAudited = cloneMap(s.SpawnAudited)
	return c
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

type replayer struct {
	state   ModelState
	states  []ModelState
	actions []string

	idOf    map[string]int
	hashOf  map[string]string
	credOf  map[string]string
	identOf map[string]string
	devOf   map[string]string
	exeOf   map[string]string
	t0      int64
	started bool
}

// Replay converts daemon events into the sequence of model states, starting
// with the model's init state.
func Replay(events []Event) ([]ModelState, error) {
	states, _, err := ReplaySteps(events)
	return states, err
}

// ReplaySteps also returns the concrete model action taken between each pair
// of consecutive states (actions[i] leads to states[i+1]).
func ReplaySteps(events []Event) ([]ModelState, []string, error) {
	r := &replayer{
		state: NewState(), idOf: map[string]int{}, hashOf: map[string]string{},
		credOf: map[string]string{}, identOf: map[string]string{},
		devOf: map[string]string{}, exeOf: map[string]string{},
	}
	r.states = append(r.states, cloneState(r.state))
	for _, ev := range events {
		if !r.started {
			r.t0 = ev.Now
			r.started = true
		}
		if err := r.advance(ev.Now); err != nil {
			return nil, nil, fmt.Errorf("event %d (%s): %w", ev.Seq, ev.Event, err)
		}
		if err := r.apply(ev); err != nil {
			return nil, nil, fmt.Errorf("event %d (%s): %w", ev.Seq, ev.Event, err)
		}
	}
	return r.states, r.actions, nil
}

func (r *replayer) advance(unix int64) error {
	target := int(unix - r.t0)
	if target < 0 {
		return fmt.Errorf("clock went backwards")
	}
	if target > MaxNow {
		return fmt.Errorf("observed clock %d exceeds model horizon %d", target, MaxNow)
	}
	for r.state.Now < target {
		err := r.step("tick", func(s *ModelState) error {
			if s.Now >= MaxNow {
				return fmt.Errorf("tick beyond MAX_NOW")
			}
			s.Now++
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// step applies one model action.  Like every action in the model, it records
// the pre-action consumed set and audit length in the shadow variables.
func (r *replayer) step(action string, fn func(*ModelState) error) error {
	s := cloneState(r.state)
	preConsumed := cloneMap(s.Consumed)
	preAudit := s.AuditLen
	if err := fn(&s); err != nil {
		return err
	}
	s.PrevConsumed = preConsumed
	s.PrevAuditLen = preAudit
	r.state = s
	r.states = append(r.states, cloneState(s))
	r.actions = append(r.actions, action)
	return nil
}

func (r *replayer) abstractID(real string) (int, error) {
	if v, ok := r.idOf[real]; ok {
		return v, nil
	}
	if len(r.idOf) >= len(modelIDs) {
		return 0, fmt.Errorf("more than %d distinct approvals", len(modelIDs))
	}
	v := len(r.idOf)
	r.idOf[real] = v
	return v, nil
}

func (r *replayer) abstractHash(real string) (string, error) {
	if v, ok := r.hashOf[real]; ok {
		return v, nil
	}
	if len(r.hashOf) >= len(modelHashes) {
		return "", fmt.Errorf("more than %d distinct challenges", len(modelHashes))
	}
	v := modelHashes[len(r.hashOf)]
	r.hashOf[real] = v
	return v, nil
}

func (r *replayer) abstractCred(real string) (string, error) {
	if v, ok := r.credOf[real]; ok {
		return v, nil
	}
	if len(r.credOf) >= len(modelCreds) {
		return "", fmt.Errorf("more than %d distinct credentials", len(modelCreds))
	}
	v := modelCreds[len(r.credOf)]
	r.credOf[real] = v
	return v, nil
}

func (r *replayer) abstractIdentity(real string) (string, error) {
	if v, ok := r.identOf[real]; ok {
		return v, nil
	}
	if len(r.identOf) >= len(modelIdenties) {
		return "", fmt.Errorf("more than %d distinct identities", len(modelIdenties))
	}
	v := modelIdenties[len(r.identOf)]
	r.identOf[real] = v
	return v, nil
}

// abstractDevice maps a real stable device ID to a model device name, with
// the same bound as identities: a trace touching more than len(modelDevices)
// distinct devices cannot be replayed and is a conversion error.
func (r *replayer) abstractDevice(real string) (string, error) {
	if v, ok := r.devOf[real]; ok {
		return v, nil
	}
	if len(r.devOf) >= len(modelDevices) {
		return "", fmt.Errorf("more than %d distinct devices", len(modelDevices))
	}
	v := modelDevices[len(r.devOf)]
	r.devOf[real] = v
	return v, nil
}

// abstractExecutable maps the observed argv[0] to a model executable
// reference; at most len(modelExes) distinct references per trace.
func (r *replayer) abstractExecutable(real string) (string, error) {
	if v, ok := r.exeOf[real]; ok {
		return v, nil
	}
	if len(r.exeOf) >= len(modelExes) {
		return "", fmt.Errorf("more than %d distinct executables", len(modelExes))
	}
	v := modelExes[len(r.exeOf)]
	r.exeOf[real] = v
	return v, nil
}

func (r *replayer) apply(ev Event) error {
	switch ev.Event {
	case "submit":
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		h, err := r.abstractHash(ev.Challenge)
		if err != nil {
			return err
		}
		exe, err := r.abstractExecutable(ev.Executable)
		if err != nil {
			return err
		}
		if ev.Expires == 0 || ev.Expires-r.t0 != int64(r.state.Now+TTL) {
			return fmt.Errorf("submit deadline does not match observed time (expires %d)", ev.Expires)
		}
		return r.step(fmt.Sprintf("submit(%d, %q, %q)", id, h, exe), func(s *ModelState) error {
			if _, ok := s.Records[id]; ok {
				return fmt.Errorf("submit: id %d already recorded", id)
			}
			for _, v := range s.ChallengeOf {
				if v == h {
					return fmt.Errorf("submit: duplicate challenge %s", h)
				}
			}
			s.Records[id] = "pending"
			s.ChallengeOf[id] = h
			s.ExpiresOf[id] = s.Now + TTL
			s.ExecRefOf[id] = exe
			return nil
		})
	case "authorize":
		// Independently observed admission (the daemon's checkApprover
		// succeeded).  This is the only way `policy` grows.
		identity, err := r.abstractIdentity(ev.Identity)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("authorize(%q)", identity), func(s *ModelState) error {
			s.Policy[identity] = true
			return nil
		})
	case "verified":
		// Independently observed signature verification (the daemon's
		// FinishLogin succeeded).  Pins a live verification on the id.
		if ev.ID == "" || ev.Cred == "" || ev.Challenge == "" || ev.Device == "" {
			return fmt.Errorf("verified: incomplete observed signature facts")
		}
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		cred, err := r.abstractCred(ev.Cred)
		if err != nil {
			return err
		}
		h, err := r.abstractHash(ev.Challenge)
		if err != nil {
			return err
		}
		device, err := r.abstractDevice(ev.Device)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("verifyAssertion(%d, %q, %q, %q)", id, cred, h, device), func(s *ModelState) error {
			if _, ok := s.Records[id]; !ok {
				return fmt.Errorf("verified: unknown id %d", id)
			}
			if s.Records[id] != "pending" {
				return fmt.Errorf("verified: id %d is %q, not pending", id, s.Records[id])
			}
			exp, ok := s.ExpiresOf[id]
			if !ok || s.Now > exp {
				return fmt.Errorf("verified: id %d is past its deadline", id)
			}
			if !s.Creds[cred] {
				return fmt.Errorf("verified: unknown credential %s", cred)
			}
			if s.BoundDevice[cred] != device {
				return fmt.Errorf("verified: credential %s is not bound to device %q", cred, device)
			}
			if ch, ok := s.ChallengeOf[id]; !ok || h != ch {
				return fmt.Errorf("verified: challenge mismatch for id %d", id)
			}
			s.LiveVerify[id] = true
			s.VerifiedChallenge[id] = h
			s.VerifiedBy[id] = cred
			s.VerifiedDevice[id] = device
			return nil
		})
	case "approve":
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		cred, err := r.abstractCred(ev.Cred)
		if err != nil {
			return err
		}
		identity, err := r.abstractIdentity(ev.Identity)
		if err != nil {
			return err
		}
		device, err := r.abstractDevice(ev.Device)
		if err != nil {
			return err
		}
		h, err := r.abstractHash(ev.Challenge)
		if err != nil {
			return err
		}
		if !r.state.Policy[identity] {
			return fmt.Errorf("approve: no observed admission for identity %q", ev.Identity)
		}
		return r.step(fmt.Sprintf("approve(%d)", id), func(s *ModelState) error {
			if _, ok := s.Records[id]; !ok {
				return fmt.Errorf("approve: unknown id %d", id)
			}
			if s.Records[id] != "pending" {
				return fmt.Errorf("approve: id %d is %s", id, s.Records[id])
			}
			exp, ok := s.ExpiresOf[id]
			if !ok || s.Now > exp {
				return fmt.Errorf("approve: id %d is past its deadline", id)
			}
			if !s.Creds[cred] {
				return fmt.Errorf("approve: unknown credential %s", cred)
			}
			if !s.LiveVerify[id] {
				return fmt.Errorf("approve: id %d has no independently observed verified assertion", id)
			}
			if s.VerifiedBy[id] != cred {
				return fmt.Errorf("approve: deciding credential %q does not match the verified assertion (%q)", cred, s.VerifiedBy[id])
			}
			if s.VerifiedDevice[id] != device {
				return fmt.Errorf("approve: device %q does not match the verified assertion (%q)", device, s.VerifiedDevice[id])
			}
			bound, ok := s.BoundIdentity[cred]
			if !ok || !s.Policy[bound] {
				return fmt.Errorf("approve: credential %s is not bound to an admitted identity", cred)
			}
			bdev, ok := s.BoundDevice[cred]
			if !ok || bdev != device {
				return fmt.Errorf("approve: credential %s is not bound to device %q", cred, device)
			}
			if ch, ok := s.ChallengeOf[id]; !ok || h != ch {
				return fmt.Errorf("approve: challenge mismatch for id %d", id)
			}
			// The decision consumes the record and the live verification.
			s.Records[id] = "consumed"
			s.Consumed[id] = true
			s.ApprovedChallenge[id] = s.VerifiedChallenge[id]
			s.ApprovedBy[id] = cred
			s.ApprovedDevice[id] = device
			s.Approvals[id] = s.Approvals[id] + 1
			s.ApprovedVerified[id] = true
			delete(s.LiveVerify, id)
			s.SpawnDeadlineOf[id] = s.Now + SpawnTTL
			s.AuditLen++
			s.Audited[id] = true
			return nil
		})
	case "approve_rejected":
		// Not a model transition: the daemon rejects before consuming.
		return nil
	case "clone_warning":
		// Not a model transition: the signature counter is outside the
		// Quint model (spec/README.md, "sign_count" is out of scope), and a
		// CloneWarning neither consumes nor rejects anything — it only
		// appends an audit entry, which the model does not count either
		// (enrolment entries are not counted today).  Treated like
		// approve_rejected: replayable, no state change.
		return nil
	case "deny":
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("deny(%d)", id), func(s *ModelState) error {
			if s.Records[id] != "pending" {
				return fmt.Errorf("deny: id %d is %q", id, s.Records[id])
			}
			s.Records[id] = "denied"
			s.AuditLen++
			s.Audited[id] = true
			return nil
		})
	case "expire":
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("expire(%d)", id), func(s *ModelState) error {
			if s.Records[id] != "pending" {
				return fmt.Errorf("expire: id %d is %q", id, s.Records[id])
			}
			exp, ok := s.ExpiresOf[id]
			if !ok || s.Now <= exp {
				return fmt.Errorf("expire: id %d is not past its deadline (now %d, deadline %d)", id, s.Now, exp)
			}
			s.Records[id] = "expired"
			s.AuditLen++
			s.Audited[id] = true
			return nil
		})
	case "execute":
		id, err := r.abstractID(ev.ID)
		if err != nil {
			return err
		}
		exe, err := r.abstractExecutable(ev.Executable)
		if err != nil {
			return err
		}
		// The observed principal of a daemon execution is root; the trace
		// records it and the replay pins it, never inventing another.
		if ev.Principal != "" && ev.Principal != "root" {
			return fmt.Errorf("execute: observed principal %q is not the model's root spawner", ev.Principal)
		}
		return r.step(fmt.Sprintf("execute(%d, %q, %q)", id, exe, "root"), func(s *ModelState) error {
			if s.Records[id] != "consumed" {
				return fmt.Errorf("execute: id %d is %q", id, s.Records[id])
			}
			exp, ok := s.ExpiresOf[id]
			if !ok || s.Now > exp {
				return fmt.Errorf("execute: id %d is past its record deadline", id)
			}
			dl, ok := s.SpawnDeadlineOf[id]
			if !ok {
				return fmt.Errorf("execute: id %d has no spawn deadline (never approved)", id)
			}
			if s.Now > dl {
				return fmt.Errorf("execute: id %d is past its spawn deadline (now %d, deadline %d)", id, s.Now, dl)
			}
			ref, ok := s.ExecRefOf[id]
			if !ok || ref != exe {
				return fmt.Errorf("execute: observed executable %q does not match the statement's reference %q", exe, ref)
			}
			if s.Executed[id] {
				return fmt.Errorf("execute: id %d executed twice", id)
			}
			s.Executed[id] = true
			s.ExecutedAt[id] = s.Now
			s.SpawnedRef[id] = exe
			s.SpawnedBy[id] = "root"
			s.SpawnAudited[id] = true
			s.AuditLen++
			s.Audited[id] = true
			return nil
		})
	case "enroll_begin":
		if r.state.EnrollWindowOpen {
			if err := r.step("closeEnrollWindow", func(s *ModelState) error {
				s.EnrollWindowOpen = false
				return nil
			}); err != nil {
				return err
			}
		}
		return r.step(`openEnrollWindow("root")`, func(s *ModelState) error {
			if s.EnrollWindowOpen {
				return fmt.Errorf("enroll_begin: window already open")
			}
			s.EnrollWindowOpen = true
			s.WindowOpenedBy = "root"
			return nil
		})
	case "enroll":
		cred, err := r.abstractCred(ev.Cred)
		if err != nil {
			return err
		}
		identity, err := r.abstractIdentity(ev.Identity)
		if err != nil {
			return err
		}
		device, err := r.abstractDevice(ev.Device)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("enroll(%q, %q, %q, \"console\")", cred, identity, device), func(s *ModelState) error {
			if !s.EnrollWindowOpen {
				return fmt.Errorf("enroll: window is closed")
			}
			if s.Creds[cred] {
				return fmt.Errorf("enroll: credential %s already registered", cred)
			}
			s.Creds[cred] = true
			s.BoundIdentity[cred] = identity
			s.BoundDevice[cred] = device
			s.EnrolledVia[cred] = "console-open"
			return nil
		})
	case "enroll_finish":
		return r.step("closeEnrollWindow", func(s *ModelState) error {
			if !s.EnrollWindowOpen {
				return fmt.Errorf("enroll_finish: window is closed")
			}
			s.EnrollWindowOpen = false
			return nil
		})
	case "bootstrap_begin":
		// The model allows a second begin to revoke and reissue; the key
		// itself is never a trace fact, so the replay pins the abstract key.
		return r.step(`bootstrapBegin("root", "k1")`, func(s *ModelState) error {
			if s.Sealed {
				return fmt.Errorf("bootstrap_begin: bootstrap is sealed")
			}
			if len(s.Creds) != 0 {
				return fmt.Errorf("bootstrap_begin: a credential is already registered")
			}
			s.BootstrapOpen = true
			s.BootstrapBy = "root"
			s.BootstrapKey = "k1"
			s.BootstrapExpires = s.Now + BootTTL
			s.ClaimIdentity = ""
			s.ClaimDevice = ""
			s.ClaimKeyOK = false
			s.ClaimFresh = false
			s.ClaimsIssued = 0
			s.BootstrapCred = ""
			return nil
		})
	case "bootstrap_claim":
		// The observed fact is that the daemon verified the key and the
		// tailnet peer; the claim locks that observed (identity, device)
		// pair before the observed window deadline.
		if !ev.ClaimVerified || ev.Identity == "" || ev.Device == "" {
			return fmt.Errorf("bootstrap_claim: missing independently observed key and peer verification")
		}
		if ev.Expires != 0 && ev.Now > ev.Expires {
			return fmt.Errorf("bootstrap_claim: observed at %d, after the observed window deadline %d", ev.Now, ev.Expires)
		}
		identity, err := r.abstractIdentity(ev.Identity)
		if err != nil {
			return err
		}
		device, err := r.abstractDevice(ev.Device)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("bootstrapClaim(%q, %q, %q)", identity, device, "k1"), func(s *ModelState) error {
			if !s.BootstrapOpen {
				return fmt.Errorf("bootstrap_claim: window is closed")
			}
			if s.Sealed {
				return fmt.Errorf("bootstrap_claim: bootstrap is sealed")
			}
			if s.ClaimIdentity != "" {
				return fmt.Errorf("bootstrap_claim: window already claimed by (%q, %q)", s.ClaimIdentity, s.ClaimDevice)
			}
			if s.BootstrapKey != "k1" {
				return fmt.Errorf("bootstrap_claim: key does not match the one in force")
			}
			if s.Now > s.BootstrapExpires {
				return fmt.Errorf("bootstrap_claim: past the window deadline (now %d, deadline %d)", s.Now, s.BootstrapExpires)
			}
			s.ClaimIdentity = identity
			s.ClaimDevice = device
			s.ClaimKeyOK = true
			s.ClaimFresh = true
			s.ClaimsIssued++
			return nil
		})
	case "bootstrap_finish":
		cred, err := r.abstractCred(ev.Cred)
		if err != nil {
			return err
		}
		identity, err := r.abstractIdentity(ev.Identity)
		if err != nil {
			return err
		}
		device, err := r.abstractDevice(ev.Device)
		if err != nil {
			return err
		}
		return r.step(fmt.Sprintf("bootstrapEnroll(%q, %q, %q)", cred, identity, device), func(s *ModelState) error {
			if !s.BootstrapOpen {
				return fmt.Errorf("bootstrap_finish: window is closed")
			}
			if s.Creds[cred] {
				return fmt.Errorf("bootstrap_finish: credential %s already registered", cred)
			}
			if len(s.Creds) != 0 {
				return fmt.Errorf("bootstrap_finish: a credential is already registered")
			}
			if s.ClaimIdentity != identity || s.ClaimDevice != device {
				return fmt.Errorf("bootstrap_finish: (%q, %q) does not match the claimed pair (%q, %q)",
					identity, device, s.ClaimIdentity, s.ClaimDevice)
			}
			if !s.ClaimKeyOK || !s.ClaimFresh {
				return fmt.Errorf("bootstrap_finish: no verified fresh claim")
			}
			if s.Now > s.BootstrapExpires {
				return fmt.Errorf("bootstrap_finish: past the window deadline (now %d, deadline %d)", s.Now, s.BootstrapExpires)
			}
			s.Creds[cred] = true
			s.BoundIdentity[cred] = identity
			s.BoundDevice[cred] = device
			s.EnrolledVia[cred] = "bootstrap-open"
			s.BootstrapOpen = false
			s.Sealed = true
			s.BootstrapCred = cred
			// The one-time key dies with the window.
			s.BootstrapKey = ""
			s.BootstrapExpires = 0
			return nil
		})
	default:
		return fmt.Errorf("unknown trace event %q", ev.Event)
	}
}

// ---------------------------------------------------------------- TLA+ render

var modelVars = []string{
	"records", "consumed", "now", "creds", "policy", "boundIdentity",
	"boundDevice", "executed", "auditLen", "enrollWindowOpen", "windowOpenedBy",
	"bootstrapOpen", "bootstrapBy", "bootstrapKey", "bootstrapExpires",
	"claimIdentity", "claimDevice", "claimKeyOK", "claimFresh", "claimsIssued", "bootstrapCred", "verifiedChallenge", "spawnAudited", "sealed",
	"challengeOf", "expiresOf", "execRefOf", "liveVerify", "verifiedBy",
	"verifiedDevice", "approvedVerified", "spawnDeadlineOf", "approvedChallenge",
	"approvedBy", "approvedDevice", "approvals", "executedAt", "enrolledVia",
	"spawnedBy", "spawnedRef", "audited", "prevConsumed", "prevAuditLen",
}

// RenderTLA emits a TraceCheck module extending the compiled Quint model.
// Init pins state 1 (and must satisfy the model's init); each of the first
// Len-1 Next branches pins exactly one transition; the last stutters.
func RenderTLA(states []ModelState, actions []string) (string, error) {
	if len(states) < 2 || len(actions) != len(states)-1 {
		return "", fmt.Errorf("trace needs at least two states and one action per transition")
	}
	var b strings.Builder
	b.WriteString("---- MODULE TraceCheck ----\n")
	b.WriteString("EXTENDS tsapprove, Integers, Sequences\n\n")
	for i, s := range states {
		// Per-field constants avoid Snowcat row-type unification over large
		// record constants, which stalled Apalache's typechecker for minutes.
		for _, field := range renderStateFields(s) {
			fmt.Fprintf(&b, "State%d_%s\n", i+1, field)
		}
		b.WriteString("\n")
	}
	b.WriteString("VARIABLE\n  (*\n    @type: Int;\n  *)\n  pos\n\n")

	b.WriteString("Init ==\n  /\\ pos = 1\n  /\\ init\n")
	for _, v := range modelVars {
		fmt.Fprintf(&b, "  /\\ %s = State1_%s\n", v, v)
	}
	b.WriteString("\nNext ==\n")
	for i := 0; i < len(states)-1; i++ {
		fmt.Fprintf(&b, "  \\/ /\\ pos = %d\n     /\\ %s\n     /\\ pos' = %d\n", i+1, actions[i], i+2)
		for _, v := range modelVars {
			fmt.Fprintf(&b, "     /\\ %s' = State%d_%s\n", v, i+2, v)
		}
	}
	fmt.Fprintf(&b, "  \\/ /\\ pos = %d\n     /\\ UNCHANGED <<%s, pos>>\n", len(states), strings.Join(modelVars, ", "))
	fmt.Fprintf(&b, "\nEnd == pos = %d\n", len(states))
	b.WriteString("\nAllInv ==\n  /\\ inv_s1\n  /\\ inv_s2\n  /\\ inv_s3\n  /\\ inv_s4\n  /\\ inv_s5\n  /\\ inv_s6\n  /\\ inv_s7\n  /\\ inv_s8\n  /\\ inv_s9\n  /\\ inv_s10\n  /\\ inv_audit_append\n  /\\ inv_claim\n  /\\ inv_verify\n  /\\ inv_audit_decision\n  /\\ inv_exec_ref\n  /\\ inv_spawn_root\n")
	b.WriteString("\n================================================================================\n")
	return b.String(), nil
}

func renderStateFields(s ModelState) []string {
	var fields []string
	add := func(name, val string) { fields = append(fields, name+" == "+val) }
	add("records", tlaIntStrMap(s.Records))
	add("consumed", tlaIntSet(s.Consumed))
	add("now", strconv.Itoa(s.Now))
	add("creds", tlaStrSet(s.Creds))
	add("policy", tlaStrSet(s.Policy))
	add("boundIdentity", tlaStrStrMap(s.BoundIdentity))
	add("boundDevice", tlaStrStrMap(s.BoundDevice))
	add("executed", tlaIntSet(s.Executed))
	add("auditLen", strconv.Itoa(s.AuditLen))
	add("enrollWindowOpen", tlaBool(s.EnrollWindowOpen))
	add("windowOpenedBy", tlaQuote(s.WindowOpenedBy))
	add("bootstrapOpen", tlaBool(s.BootstrapOpen))
	add("bootstrapBy", tlaQuote(s.BootstrapBy))
	add("bootstrapKey", tlaQuote(s.BootstrapKey))
	add("bootstrapExpires", strconv.Itoa(s.BootstrapExpires))
	add("claimIdentity", tlaQuote(s.ClaimIdentity))
	add("claimDevice", tlaQuote(s.ClaimDevice))
	add("claimKeyOK", tlaBool(s.ClaimKeyOK))
	add("claimFresh", tlaBool(s.ClaimFresh))
	add("claimsIssued", strconv.Itoa(s.ClaimsIssued))
	add("bootstrapCred", tlaQuote(s.BootstrapCred))
	add("verifiedChallenge", tlaIntStrMap(s.VerifiedChallenge))
	add("spawnAudited", tlaIntSet(s.SpawnAudited))
	add("sealed", tlaBool(s.Sealed))
	add("challengeOf", tlaIntStrMap(s.ChallengeOf))
	add("expiresOf", tlaIntIntMap(s.ExpiresOf))
	add("execRefOf", tlaIntStrMap(s.ExecRefOf))
	add("liveVerify", tlaIntSet(s.LiveVerify))
	add("verifiedBy", tlaIntStrMap(s.VerifiedBy))
	add("verifiedDevice", tlaIntStrMap(s.VerifiedDevice))
	add("approvedVerified", tlaIntSet(s.ApprovedVerified))
	add("spawnDeadlineOf", tlaIntIntMap(s.SpawnDeadlineOf))
	add("approvedChallenge", tlaIntStrMap(s.ApprovedChallenge))
	add("approvedBy", tlaIntStrMap(s.ApprovedBy))
	add("approvedDevice", tlaIntStrMap(s.ApprovedDevice))
	add("approvals", tlaIntIntMap(s.Approvals))
	add("executedAt", tlaIntIntMap(s.ExecutedAt))
	add("enrolledVia", tlaStrStrMap(s.EnrolledVia))
	add("spawnedBy", tlaIntStrMap(s.SpawnedBy))
	add("spawnedRef", tlaIntStrMap(s.SpawnedRef))
	add("audited", tlaIntSet(s.Audited))
	add("prevConsumed", tlaIntSet(s.PrevConsumed))
	add("prevAuditLen", strconv.Itoa(s.PrevAuditLen))
	return fields
}

func tlaBool(b bool) string {
	if b {
		return "TRUE"
	}
	return "FALSE"
}

func tlaQuote(s string) string {
	return strconv.Quote(s)
}

func tlaIntSet(m map[int]bool) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = strconv.Itoa(k)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func tlaStrSet(m map[string]bool) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = strconv.Quote(k)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func tlaIntStrMap(m map[int]string) string {
	if len(m) == 0 {
		return "SetAsFun({})"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("<<%d, %s>>", k, strconv.Quote(m[k]))
	}
	return "SetAsFun({" + strings.Join(parts, ", ") + "})"
}

func tlaIntIntMap(m map[int]int) string {
	if len(m) == 0 {
		return "SetAsFun({})"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("<<%d, %d>>", k, m[k])
	}
	return "SetAsFun({" + strings.Join(parts, ", ") + "})"
}

func tlaStrStrMap(m map[string]string) string {
	if len(m) == 0 {
		return "SetAsFun({})"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("<<%s, %s>>", strconv.Quote(k), strconv.Quote(m[k]))
	}
	return "SetAsFun({" + strings.Join(parts, ", ") + "})"
}
