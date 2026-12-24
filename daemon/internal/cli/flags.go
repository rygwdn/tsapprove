package cli

import (
	"flag"
	"time"
)

// Flag spelling convention (SPEC.md §6):
//
//   - Long options are spelled --kebab-case (e.g. --state-dir). Go's flag
//     package accepts the single-dash spelling for the same flag, so every
//     legacy invocation (-config, -socket, -policy-identities, …) stays
//     byte-compatible and is preserved.
//   - Common flags carry a consistent single-dash one-letter short alias:
//     -c --config, -s --socket, -r --reason, -i --id, -w --wait,
//     -d --cwd. Setup's one-off provisioning flags are long-only (their
//     initials would collide and none of them are common client flags).
//   - `--` still terminates flag parsing everywhere, so the command argv
//     after it reaches the executor untouched.
//
// The str/dur helpers below register the long option and its short alias on
// one shared value: both spellings carry the same default, and whichever
// appears on the command line wins.

// strFlag registers a string long option with an optional one-letter short
// alias ("" = none) sharing the same value.
func strFlag(fs *flag.FlagSet, long, short, def, usage string) *string {
	p := fs.String(long, def, usage)
	if short != "" {
		fs.StringVar(p, short, def, usage+" (short: -"+short+")")
	}
	return p
}

// durFlag registers a duration long option with an optional short alias.
func durFlag(fs *flag.FlagSet, long, short string, def time.Duration, usage string) *time.Duration {
	p := fs.Duration(long, def, usage)
	if short != "" {
		fs.DurationVar(p, short, def, usage+" (short: -"+short+")")
	}
	return p
}


