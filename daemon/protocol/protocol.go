// Package protocol re-exports the daemon's unix-socket wire protocol so that
// sibling binaries (the M3 tailnet UI) share the exact request/response types,
// method names and strict decoder instead of copying them. The single
// implementation lives in tsapprove/internal/daemon/protocol.go (SPEC.md §6:
// newline-delimited JSON, DisallowUnknownFields, duplicate-key and trailing-
// data rejection, bounded fields).
package protocol

import "tsapprove/internal/daemon"

// Wire types, aliased not copied: a change to the daemon's protocol is a
// compile error in the UI.
type (
	Request        = daemon.Request
	Response       = daemon.Response
	PendingInfo    = daemon.PendingInfo
	ExecutableInfo = daemon.ExecutableInfo
	DisplayEnv     = daemon.DisplayEnv
	CredentialInfo = daemon.CredentialInfo
)

// Methods (SPEC.md §6).
const (
	MethodSubmit         = daemon.MethodSubmit
	MethodResult         = daemon.MethodResult
	MethodPending        = daemon.MethodPending
	MethodApproveBegin   = daemon.MethodApproveBegin
	MethodApprove        = daemon.MethodApprove
	MethodDeny           = daemon.MethodDeny
	MethodEnrollBegin    = daemon.MethodEnrollBegin
	MethodEnrollFinish   = daemon.MethodEnrollFinish
	MethodCredList       = daemon.MethodCredList
	MethodCredRevoke     = daemon.MethodCredRevoke
	MethodWatch          = daemon.MethodWatch
	MethodBootstrapBegin = daemon.MethodBootstrapBegin
	MethodBootstrapClaim = daemon.MethodBootstrapClaim
	MethodBootstrapFin   = daemon.MethodBootstrapFin
	MethodPing           = daemon.MethodPing
)

// Request bounds mirrored from the daemon (protocol.go).
const (
	MaxBlobField = daemon.MaxBlobField
	MaxIdentity  = daemon.MaxIdentity
	MaxKeyLen    = daemon.MaxKeyLen
)

// DecodeRequest parses one newline-terminated line with the daemon's strict
// decoder: unknown fields rejected, duplicate keys rejected, trailing data
// rejected.
func DecodeRequest(line []byte) (Request, error) {
	return daemon.DecodeRequest(line)
}

// CheckNoDuplicateKeys validates a JSON value's structure the way the
// daemon's strict decoder does (TSA-15): duplicate keys — exact or
// case-folded — and nesting deeper than the bound are rejected.
func CheckNoDuplicateKeys(data []byte) error {
	return daemon.CheckNoDuplicateKeys(data)
}

// MaxLineLen is the parser's bound on one request line (TSA-15).
const MaxLineLen = daemon.MaxLineLen
