// Package core is the daemon's typed boundary to the Dafny-verified kernel.
//
// Everything the daemon decides goes through this package: the statement
// codec and challenge derivation (P1), the pending-store decision and consume
// transition (P2, P4), and the admission policy (P3).  The generated Go lives
// in internal/coregen and is produced by daemon/run.sh; this file is the only
// place that knows its Dafny-shaped API.
package core

import (
	"crypto/sha256"
	"errors"
	"fmt"

	m_Policy "tsapprove/internal/coregen/Policy"
	m_State "tsapprove/internal/coregen/State"
	m_Statement "tsapprove/internal/coregen/Statement"
	"tsapprove/internal/coregen/dafny"
)

// ---------------------------------------------------------------- sequences

// SeqNat converts bytes to a Dafny seq<nat>.
func SeqNat(bs []byte) dafny.Sequence {
	vals := make([]interface{}, len(bs))
	for i, b := range bs {
		vals[i] = dafny.IntOfUint8(b)
	}
	return dafny.SeqOf(vals...)
}

// Bytes converts a Dafny seq<nat> back to bytes.  The kernel only ever handles
// elements 0..255 at this boundary (core README, Assumptions).
func Bytes(s dafny.Sequence) []byte {
	out := make([]byte, s.Cardinality())
	for i := range out {
		out[i] = s.Select(uint32(i)).(dafny.Int).Uint8()
	}
	return out
}

// Text renders a Dafny sequence of characters (the output of Render) as a Go
// string.
func Text(s dafny.Sequence) string {
	var b []rune
	for i := uint32(0); i < s.Cardinality(); i++ {
		switch e := s.Select(i).(type) {
		case dafny.Char:
			b = append(b, rune(e))
		case dafny.CodePoint:
			b = append(b, rune(e))
		default:
			panic("core.Text: non-character element")
		}
	}
	return string(b)
}

// ---------------------------------------------------------------- statements

// StatementSpec is the daemon-side shape of an approval statement
// (SPEC.md §3).  The kernel validates widths and bounds; this struct only
// carries them.
type StatementSpec struct {
	HostStableID []byte
	ApprovalID   []byte
	Nonce        []byte
	IssuedAt     int64
	ExpiresAt    int64
	RequesterUID uint32
	Argv         [][]byte
	Cwd          []byte
	Env          [][2][]byte
	Reason       []byte
}

// NewStatement builds a kernel Statement and enforces Statement.Valid.
func NewStatement(sp StatementSpec) (m_Statement.Statement, error) {
	argv := make([]interface{}, len(sp.Argv))
	for i, a := range sp.Argv {
		argv[i] = SeqNat(a)
	}
	env := make([]interface{}, len(sp.Env))
	for i, kv := range sp.Env {
		env[i] = dafny.TupleOf(SeqNat(kv[0]), SeqNat(kv[1]))
	}
	s := m_Statement.Companion_Statement_.Create_Statement_(
		SeqNat(sp.HostStableID), SeqNat(sp.ApprovalID), SeqNat(sp.Nonce),
		dafny.IntOfInt64(sp.IssuedAt), dafny.IntOfInt64(sp.ExpiresAt),
		dafny.IntOfUint32(sp.RequesterUID),
		dafny.SeqOf(argv...), SeqNat(sp.Cwd), dafny.SeqOf(env...), SeqNat(sp.Reason))
	if !m_Statement.Companion_Default___.Valid(s) {
		return m_Statement.Companion_Statement_.Default(), errors.New("statement violates kernel bounds")
	}
	return s, nil
}

// Encode returns the canonical statement bytes.
func Encode(s m_Statement.Statement) []byte {
	return Bytes(m_Statement.Companion_Default___.Encode(s))
}

// Decode parses canonical statement bytes.  ok is false for malformed or
// non-canonical input (the kernel re-encodes and compares).
func Decode(b []byte) (s m_Statement.Statement, ok bool) {
	got := m_Statement.Companion_Default___.Decode(SeqNat(b))
	if !got.Is_Some() {
		return m_Statement.Companion_Statement_.Default(), false
	}
	return got.Dtor_v().(m_Statement.Statement), true
}

// DisplayData extracts user-facing fields from the canonical statement bytes.
// It never derives display fields from Render, which remains the daemon's
// independent canonical text representation.
type DisplayData struct {
	HostStableID []byte
	ApprovalID   []byte
	IssuedAt     int64
	ExpiresAt    int64
	RequesterUID uint32
	Argv         []string
	Cwd          string
	Env          [][2]string
	Reason       string
}

func DecodeDisplayData(b []byte) (DisplayData, bool) {
	s, ok := Decode(b)
	if !ok {
		return DisplayData{}, false
	}
	d := DisplayData{
		HostStableID: Bytes(s.Dtor_hostStableId()),
		ApprovalID:   Bytes(s.Dtor_approvalId()),
		IssuedAt:     s.Dtor_issuedAt().Int64(),
		ExpiresAt:    s.Dtor_expiresAt().Int64(),
		RequesterUID: s.Dtor_requesterUid().Uint32(),
		Cwd:          string(Bytes(s.Dtor_cwd())),
		Reason:       string(Bytes(s.Dtor_reason())),
	}
	argv := s.Dtor_argv()
	d.Argv = make([]string, argv.Cardinality())
	for i := range d.Argv {
		d.Argv[i] = string(Bytes(argv.Select(uint32(i)).(dafny.Sequence)))
	}
	env := s.Dtor_env()
	d.Env = make([][2]string, env.Cardinality())
	for i := range d.Env {
		pair := env.Select(uint32(i)).(dafny.Tuple)
		d.Env[i] = [2]string{
			string(Bytes((*pair.IndexInt(0)).(dafny.Sequence))),
			string(Bytes((*pair.IndexInt(1)).(dafny.Sequence))),
		}
	}
	return d, true
}

// Render is the operator-facing text of a statement.
func Render(s m_Statement.Statement) string {
	return Text(m_Statement.Companion_Default___.Render(s))
}

// Challenge is SHA-256("tsapprove/challenge/v1\0" || statement).
//
// The kernel proves the preimage (ChallengeInput) is injective; lifting that
// through SHA-256 relies on collision resistance, which is in the TCB
// (SPEC.md §10).
func Challenge(s m_Statement.Statement) []byte {
	pre := Bytes(m_Statement.Companion_Default___.ChallengeInput(s))
	h := sha256.Sum256(pre)
	return h[:]
}

// ---------------------------------------------------------------- state

// Status mirrors State.Status.
type Status int

const (
	Pending Status = iota
	Consumed
	Denied
	Expired
)

func (s Status) String() string {
	switch s {
	case Pending:
		return "pending"
	case Consumed:
		return "consumed"
	case Denied:
		return "denied"
	case Expired:
		return "expired"
	}
	return "unknown"
}

func statusToDafny(s Status) m_State.Status {
	switch s {
	case Consumed:
		return m_State.Companion_Status_.Create_Consumed_()
	case Denied:
		return m_State.Companion_Status_.Create_Denied_()
	case Expired:
		return m_State.Companion_Status_.Create_Expired_()
	default:
		return m_State.Companion_Status_.Create_Pending_()
	}
}

func statusFromDafny(s m_State.Status) Status {
	switch {
	case s.Is_Consumed():
		return Consumed
	case s.Is_Denied():
		return Denied
	case s.Is_Expired():
		return Expired
	default:
		return Pending
	}
}

// Record is one pending approval as the kernel sees it.
type Record struct {
	ID        []byte
	Challenge []byte
	ExpiresAt int64
	Status    Status
}

// Principal is the (identity, device) pair a credential is bound to at
// enrollment. Approvals must present the whole pair, not either half.
type Principal struct {
	User   []byte
	Device []byte
}

// Store is the kernel's view of the pending table plus the credential
// registry (credential id -> bound (identity, device) pair).
type Store struct {
	records []Record
	creds   map[string]Principal
}

// NewStore builds a kernel Store from the daemon's records and credentials.
func NewStore(records []Record, creds map[string]Principal) Store {
	return Store{records: records, creds: creds}
}

func (st Store) toDafny() m_State.Store {
	rb := dafny.NewMapBuilder()
	for _, r := range st.records {
		rb.Add(SeqNat(r.ID), m_State.Companion_Record_.Create_Record_(
			SeqNat(r.Challenge), dafny.IntOfInt64(r.ExpiresAt), statusToDafny(r.Status)))
	}
	cb := dafny.NewMapBuilder()
	for id, p := range st.creds {
		cb.Add(SeqNat([]byte(id)), m_State.Companion_Principal_.Create_Principal_(
			SeqNat(p.User), SeqNat(p.Device)))
	}
	return m_State.Companion_Store_.Create_Store_(rb.ToMap(), cb.ToMap())
}

// Verdict is a Decide result flattened for the daemon.
type Verdict struct {
	Execute bool
	Reason  string // kernel rejection constructor name when !Execute
}

// Decide runs the verified decision (P2/S1–S5) for one approval attempt.
// device is the stable device ID the approval is presented from; the kernel
// requires the enrolled (identity, device) pair, not either half.
func (st Store) Decide(id, credID, identity, device, presentedChallenge []byte, now int64) Verdict {
	d := m_State.Companion_Default___.Decide(st.toDafny(), SeqNat(id), SeqNat(credID),
		SeqNat(identity), SeqNat(device), SeqNat(presentedChallenge), dafny.IntOfInt64(now))
	if d.Is_Execute() {
		return Verdict{Execute: true}
	}
	return Verdict{Reason: rejectionName(d.Dtor_kind())}
}

func rejectionName(r m_State.Rejection) string {
	switch {
	case r.Is_NoSuchPending():
		return "NoSuchPending"
	case r.Is_AlreadyConsumed():
		return "AlreadyConsumed"
	case r.Is_AlreadyDenied():
		return "AlreadyDenied"
	case r.Is_ExpiredRecord():
		return "ExpiredRecord"
	case r.Is_UnknownCredential():
		return "UnknownCredential"
	case r.Is_IdentityMismatch():
		return "IdentityMismatch"
	case r.Is_DeviceMismatch():
		return "DeviceMismatch"
	case r.Is_ChallengeMismatch():
		return "ChallengeMismatch"
	}
	return "Unknown"
}

// Consume applies the verified Consume transition and returns each record's
// post-state.  Callers hold their store lock across Decide+Consume so an
// approval is consumed exactly once before anything is spawned.
func (st Store) Consume(id []byte) []Record {
	out := m_State.Companion_Default___.Consume(st.toDafny(), SeqNat(id))
	records := make([]Record, 0, len(st.records))
	for _, r := range st.records {
		rec := out.Dtor_records().Get(SeqNat(r.ID))
		if rec == nil {
			continue
		}
		dr := rec.(m_State.Record)
		records = append(records, Record{
			ID: r.ID, Challenge: Bytes(dr.Dtor_challenge()),
			ExpiresAt: dr.Dtor_expiresAt().Int64(),
			Status:    statusFromDafny(dr.Dtor_status()),
		})
	}
	return records
}

// ---------------------------------------------------------------- policy

// Policy is the local admission policy (SPEC.md §2), mirroring Policy.dfy.
type Policy struct {
	RequiredRole string
	Identities   []string
	Tags         []string
	Devices      []string
}

// Peer is a normalised connection identity.  In M2 the identity arrives over
// the unix socket from the UI process; M3 replaces it with WhoIs output.
type Peer struct {
	LoginName string
	StableID  string
	Tags      []string
	Role      string
	IsSelf    bool
	IsRouted  bool
}

// Authorize runs the verified admission policy.  It returns the kernel's
// rejection constructor name when denied.
func Authorize(p Peer, pol Policy) (admitted bool, reason string) {
	strs := func(xs []string) []interface{} {
		out := make([]interface{}, len(xs))
		for i, x := range xs {
			out[i] = dafny.SeqOfString(x)
		}
		return out
	}
	tags := make([]interface{}, len(p.Tags))
	for i, t := range p.Tags {
		tags[i] = dafny.SeqOfString(t)
	}
	var role m_Policy.Role
	if p.Role == "" {
		role = m_Policy.Companion_Role_.Create_NoRole_()
	} else {
		role = m_Policy.Companion_Role_.Create_Role_(dafny.SeqOfString(p.Role))
	}
	peer := m_Policy.Companion_Peer_.Create_Peer_(
		dafny.SeqOfString(p.LoginName), dafny.SeqOfString(p.StableID),
		dafny.SetOf(tags...), role, p.IsSelf, p.IsRouted)
	policy := m_Policy.Companion_Policy_.Create_Policy_(
		dafny.SeqOfString(pol.RequiredRole),
		dafny.SetOf(strs(pol.Identities)...),
		dafny.SetOf(strs(pol.Tags)...),
		dafny.SetOf(strs(pol.Devices)...))
	res := m_Policy.Companion_Default___.Authorize(peer, policy)
	if res.Is_Admitted() {
		return true, ""
	}
	k := res.Dtor_kind()
	switch {
	case k.Is_SelfConnection():
		return false, "SelfConnection"
	case k.Is_RoutedTraffic():
		return false, "RoutedTraffic"
	case k.Is_MissingCapability():
		return false, "MissingCapability"
	}
	return false, "NotAdmitted"
}

// CheckStatement decodes and re-encodes statement bytes, returning the
// canonical kernel value.  Used by the daemon to make sure the bytes it stores
// are exactly the bytes the kernel would encode.
func CheckStatement(b []byte) (m_Statement.Statement, error) {
	s, ok := Decode(b)
	if !ok {
		return m_Statement.Companion_Statement_.Default(), errors.New("statement is not canonical")
	}
	if fmt.Sprintf("%x", Encode(s)) != fmt.Sprintf("%x", b) {
		return m_Statement.Companion_Statement_.Default(), errors.New("statement does not round-trip")
	}
	return s, nil
}
