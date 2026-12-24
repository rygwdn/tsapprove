package daemon

import (
	"errors"
	"strings"
)

func requireNonblankReason(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("reason is required and must not be blank")
	}
	return nil
}
