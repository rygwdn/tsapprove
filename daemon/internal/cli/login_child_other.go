//go:build !darwin && !linux

package cli

import (
	"errors"

	"tsapprove/internal/setup"
)

func runLoginAsUIUser(setup.Plan, string) (setup.LoginResult, error) {
	return setup.LoginResult{}, errors.New("setup: UI login privilege separation is unsupported on this operating system")
}

func SetupLoginChild() error {
	return errors.New("setup: UI login helper is unsupported on this operating system")
}
