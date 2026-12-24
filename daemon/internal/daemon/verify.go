package daemon

import "tsapprove/internal/core"

// ChallengeOf re-derives the statement challenge from canonical statement
// bytes.  It is the same derivation the daemon used when the approval was
// submitted, so an audit entry can be checked offline.
func ChallengeOf(statement []byte) ([]byte, error) {
	s, err := core.CheckStatement(statement)
	if err != nil {
		return nil, err
	}
	return core.Challenge(s), nil
}
