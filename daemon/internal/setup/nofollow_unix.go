//go:build darwin || linux

package setup

import "syscall"

// flagNoFollow makes OpenFile refuse a symlinked final component (ELOOP)
// instead of following it.
const flagNoFollow = syscall.O_NOFOLLOW
