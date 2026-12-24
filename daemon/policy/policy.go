// Package policy exposes the daemon's verified admission decision to sibling
// binaries — the M3 tailnet UI. The decision itself lives in the Dafny kernel
// (core/Policy.dfy, P3: total, deny-by-default) and is reached through
// tsapprove/internal/core; this package adds nothing to it. It exists only so
// that the UI module, which cannot import internal packages, feeds its
// normalized WhoIs peer into the SAME policy path the daemon uses instead of
// reimplementing the decision.
//
// SPEC.md §2: a self-connection is never admitted, routed traffic is never
// admitted, the app capability role is required, and admission is by device
// allowlist, then identity, then tag. Denial is the default.
package policy

import "tsapprove/internal/core"

// Peer is a normalised connection identity (fields identical to core.Peer).
type Peer = core.Peer

// Policy is the local admission policy (fields identical to core.Policy).
type Policy = core.Policy

// Authorize is the daemon's verified admission decision. It returns the
// kernel's rejection constructor name (SelfConnection, RoutedTraffic,
// MissingCapability, NotAdmitted) when denied.
func Authorize(p Peer, pol Policy) (admitted bool, reason string) {
	return core.Authorize(p, pol)
}
