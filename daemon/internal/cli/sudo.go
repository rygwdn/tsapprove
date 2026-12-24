package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"tsapprove/internal/daemon"
	"tsapprove/internal/privs"
)

// DefaultDaemonSocket is the daemon control socket of SPEC.md §6. `tsapprove
// sudo` defaults to it; the operator never has to pass a path.
// macOS has no /run (it is /private/var/run); setup writes the Darwin config
// with /var/run/tsapprove/control.sock, so the client default must match.
var DefaultDaemonSocket = func() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/tsapprove/control.sock"
	}
	return "/run/tsapprove/control.sock"
}()

// Sudo is the single binary's `tsapprove sudo` subcommand: the non-root
// submission interface (SPEC.md §4 step 1, combined). It behaves like sudo,
// not like a status tool:
//
//   - stdout and stderr carry the executed command's live output on the
//     matching streams, without submit or status chatter;
//   - it blocks on the same authenticated socket until approval plus execution,
//     denial, or expiry. A disconnect detaches output but does not cancel an
//     approved execution; `tsapprove result --id ...` remains the independent
//     way to retrieve bounded historical output;
//   - the exit status is the executed command's actual exit status (denied
//     and expired are failures, exit 1);
//   - stdin is never forwarded and no terminal is allocated: the executed
//     command runs non-interactively on the daemon side.
//
// It requires a non-root caller: root has nothing to approve, and a
// setuid-style half elevation is refused (privs.RequireNonRoot). It writes no
// files and takes no paths to create — the only side effects are the socket
// conversation and the two output streams.
func Sudo(st Streams, args []string) (int, error) {
	if err := privs.RequireNonRoot(st.Prog + " sudo"); err != nil {
		return 1, err
	}
	fs := flag.NewFlagSet("sudo", flag.ContinueOnError)
	fs.SetOutput(st.Err)
	socket := strFlag(fs, "socket", "s", DefaultDaemonSocket, "daemon socket")
	cwd := strFlag(fs, "cwd", "d", "", "working directory (default: current)")
	reason := strFlag(fs, "reason", "r", "", "why this command needs approval")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return 2, errors.New("sudo: no command given; usage: tsapprove sudo --reason <text> -- <argv...>")
	}
	if strings.TrimSpace(*reason) == "" {
		return 2, errors.New("sudo: --reason is required and must not be blank")
	}
	if *cwd == "" {
		var err error
		*cwd, err = os.Getwd()
		if err != nil {
			return 1, err
		}
	}
	if !filepath.IsAbs(*cwd) {
		return 2, errors.New("sudo: --cwd must be absolute")
	}

	c, err := dial(*socket)
	if err != nil {
		return 1, fmt.Errorf("daemon socket %s: %w (is the daemon running?)", *socket, err)
	}
	defer c.conn.Close()
	b, err := json.Marshal(daemon.Request{Method: daemon.MethodSubmitStream, Argv: argv, Cwd: *cwd, Reason: *reason})
	if err != nil {
		return 1, err
	}
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		return 1, err
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return 1, fmt.Errorf("daemon connection lost during streamed submission: %w", err)
	}
	var initial daemon.Response
	if err := json.Unmarshal(line, &initial); err != nil {
		return 1, fmt.Errorf("bad daemon response: %w", err)
	}
	if !initial.OK {
		return 1, errors.New(initial.Error)
	}
	for {
		line, err = c.r.ReadBytes('\n')
		if err != nil {
			return 1, fmt.Errorf("daemon connection lost during streamed execution: %w", err)
		}
		var frame daemon.Response
		if err := json.Unmarshal(line, &frame); err != nil {
			return 1, fmt.Errorf("bad daemon stream frame: %w", err)
		}
		switch frame.Frame {
		case "chunk":
			chunk, err := base64.StdEncoding.DecodeString(frame.Data)
			if err != nil {
				return 1, fmt.Errorf("bad daemon stream chunk: %w", err)
			}
			if frame.Stream == "stdout" {
				_, _ = st.Out.Write(chunk)
			} else if frame.Stream == "stderr" {
				_, _ = st.Err.Write(chunk)
			} else {
				return 1, errors.New("bad daemon stream name")
			}
		case "terminal":
			return sudoStreamResult(st, frame), nil
		default:
			return 1, errors.New("bad daemon stream frame")
		}
	}
}

func sudoStreamResult(st Streams, frame daemon.Response) int {
	if frame.Status == "denied" || frame.Status == "expired" {
		return 1
	}
	if frame.Error != "" {
		fmt.Fprintf(st.Err, "%s sudo: command failed to run: %s\n", st.Prog, frame.Error)
		return 1
	}
	if frame.ExitCode != nil {
		return *frame.ExitCode
	}
	return 1
}
