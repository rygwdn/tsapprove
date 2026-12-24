package setup

import (
	"errors"
	"os/user"
)

// isUnknownGroup / isUnknownUser detect os/user's not-found sentinels by
// type. The sentinels are string types, so errors.Is against a different
// UnknownGroupError value never matches; errors.As is the correct check.
func isUnknownGroup(err error) bool {
	var e user.UnknownGroupError
	return errors.As(err, &e)
}

func isUnknownUser(err error) bool {
	var e user.UnknownUserError
	return errors.As(err, &e)
}
