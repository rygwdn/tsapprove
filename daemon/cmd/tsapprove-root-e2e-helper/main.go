// Command tsapprove-root-e2e-helper is the test-only socket client for
// scripts/root-e2e.sh (the root-in-docker CI job). It is NOT shipped: the
// release builds enumerate their binaries explicitly and this helper is not
// one of them.
//
// It speaks the real daemon protocol (SPEC.md §6) over the unix socket with a
// synthetic passkey (virtualwebauthn, the same library the daemon tests use),
// so the root e2e can exercise the whole real-root flow — enroll (root peer
// only), approve (verified assertion), deny, pending — without a browser or a
// live tailnet. The synthetic credential is persisted to a 0600 state file so
// enroll and the later approve/deny steps can be separate invocations.
// Signature counters round-trip with the state file: approve saves the
// authenticator/credential back after signing.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"

	"github.com/descope/virtualwebauthn"

	"tsapprove/internal/daemon"
)

const usage = `usage: tsapprove-root-e2e-helper <enroll|approve|deny|pending|ping> [flags]

  enroll  -socket S -identity I -device D -state F -rp-id R [-label L]
  approve -socket S -id HEX -identity I -device D -state F -rp-id R [-origin O]
  deny    -socket S -id HEX -identity I -device D
  pending -socket S
  ping    -socket S
`

// helperState is the persisted synthetic authenticator + credential.
type helperState struct {
	Authenticator virtualwebauthn.Authenticator `json:"authenticator"`
	Credential    virtualwebauthn.Credential    `json:"credential"`
}

func saveState(path string, st helperState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func loadState(path string) (helperState, error) {
	var st helperState
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("parse state %s: %w", path, err)
	}
	if st.Credential.Key == nil {
		return st, errors.New("helper state has no credential key")
	}
	return st, nil
}

// call sends one NDJSON request on a fresh connection and reads one response.
func call(socket string, req daemon.Request) (daemon.Response, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return daemon.Response{}, err
	}
	defer conn.Close()
	b, err := json.Marshal(req)
	if err != nil {
		return daemon.Response{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return daemon.Response{}, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return daemon.Response{}, err
	}
	var resp daemon.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return daemon.Response{}, fmt.Errorf("bad daemon response: %w", err)
	}
	return resp, nil
}

func ok(resp daemon.Response, what string) error {
	if !resp.OK {
		return fmt.Errorf("%s: %s", what, resp.Error)
	}
	return nil
}

func rp(id, origin string) virtualwebauthn.RelyingParty {
	if origin == "" {
		origin = "https://" + id
	}
	return virtualwebauthn.RelyingParty{Name: "tsapprove", ID: id, Origin: origin}
}

type flags struct {
	socket, identity, device, state, rpID, origin, id, label string
}

func parseFlags(name string, args []string, need func(*flags) error) (*flags, error) {
	f := &flags{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&f.socket, "socket", "", "daemon control socket path")
	fs.StringVar(&f.identity, "identity", "", "approver identity (enroll/approve/deny)")
	fs.StringVar(&f.device, "device", "", "approver device/stable id (enroll/approve/deny)")
	fs.StringVar(&f.state, "state", "", "helper state file (enroll/approve)")
	fs.StringVar(&f.rpID, "rp-id", "", "WebAuthn RP ID (enroll/approve; from the daemon config)")
	fs.StringVar(&f.origin, "origin", "", "WebAuthn origin (default https://<rp-id>)")
	fs.StringVar(&f.id, "id", "", "approval id hex (approve/deny)")
	fs.StringVar(&f.label, "label", "root-e2e synthetic key", "credential label (enroll)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if f.socket == "" {
		return nil, errors.New("-socket is required")
	}
	if need != nil {
		if err := need(f); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func cmdPing(args []string) error {
	f, err := parseFlags("ping", args, nil)
	if err != nil {
		return err
	}
	resp, err := call(f.socket, daemon.Request{Method: daemon.MethodPing})
	if err != nil {
		return err
	}
	return ok(resp, "ping")
}

func cmdPending(args []string) error {
	f, err := parseFlags("pending", args, nil)
	if err != nil {
		return err
	}
	resp, err := call(f.socket, daemon.Request{Method: daemon.MethodPending})
	if err != nil {
		return err
	}
	if err := ok(resp, "pending"); err != nil {
		return err
	}
	// Dump the raw response: callers grep the executable warning / identity
	// fields the CLI's human rendering does not show.
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func cmdEnroll(args []string) error {
	f, err := parseFlags("enroll", args, func(f *flags) error {
		for _, p := range []struct{ v, n string }{{f.identity, "-identity"}, {f.device, "-device"}, {f.state, "-state"}, {f.rpID, "-rp-id"}} {
			if p.v == "" {
				return errors.New(p.n + " is required")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	begin, err := call(f.socket, daemon.Request{Method: daemon.MethodEnrollBegin, Identity: f.identity, Label: f.label})
	if err != nil {
		return err
	}
	if err := ok(begin, "enroll_begin"); err != nil {
		return err
	}
	attOpts, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKey))
	if err != nil {
		return fmt.Errorf("parse attestation options: %w", err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attResp := virtualwebauthn.CreateAttestationResponse(rp(f.rpID, f.origin), auth, cred, *attOpts)
	fin, err := call(f.socket, daemon.Request{
		Method: daemon.MethodEnrollFinish, Identity: f.identity, Device: f.device,
		Token: begin.Token, Credential: attResp,
	})
	if err != nil {
		return err
	}
	if err := ok(fin, "enroll_finish"); err != nil {
		return err
	}
	if err := saveState(f.state, helperState{Authenticator: auth, Credential: cred}); err != nil {
		return err
	}
	fmt.Printf("enrolled credential %s for %s\n", fin.CredID, f.identity)
	return nil
}

func cmdApprove(args []string) error {
	f, err := parseFlags("approve", args, func(f *flags) error {
		for _, p := range []struct{ v, n string }{{f.id, "-id"}, {f.identity, "-identity"}, {f.device, "-device"}, {f.state, "-state"}, {f.rpID, "-rp-id"}} {
			if p.v == "" {
				return errors.New(p.n + " is required")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	st, err := loadState(f.state)
	if err != nil {
		return err
	}
	begin, err := call(f.socket, daemon.Request{Method: daemon.MethodApproveBegin, ID: f.id, Identity: f.identity, Device: f.device})
	if err != nil {
		return err
	}
	if err := ok(begin, "approve_begin"); err != nil {
		return err
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		return fmt.Errorf("parse assertion options: %w", err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(rp(f.rpID, f.origin), st.Authenticator, st.Credential, *assertOpts)
	// Persist first: the assertion consumed a signature-counter step
	// client-side, and the next approve must not replay this counter value.
	if err := saveState(f.state, st); err != nil {
		return err
	}
	resp, err := call(f.socket, daemon.Request{
		Method: daemon.MethodApprove, ID: f.id, Identity: f.identity, Device: f.device,
		Assertion: assertion,
	})
	if err != nil {
		return err
	}
	if err := ok(resp, "approve"); err != nil {
		return err
	}
	fmt.Printf("approved %s (status %s)\n", f.id, resp.Status)
	return nil
}

func cmdDeny(args []string) error {
	f, err := parseFlags("deny", args, func(f *flags) error {
		for _, p := range []struct{ v, n string }{{f.id, "-id"}, {f.identity, "-identity"}, {f.device, "-device"}} {
			if p.v == "" {
				return errors.New(p.n + " is required")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	resp, err := call(f.socket, daemon.Request{Method: daemon.MethodDeny, ID: f.id, Identity: f.identity, Device: f.device})
	if err != nil {
		return err
	}
	if err := ok(resp, "deny"); err != nil {
		return err
	}
	fmt.Printf("denied %s (status %s)\n", f.id, resp.Status)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "deny":
		err = cmdDeny(os.Args[2:])
	case "pending":
		err = cmdPending(os.Args[2:])
	case "ping":
		err = cmdPing(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tsapprove-root-e2e-helper:", err)
		os.Exit(1)
	}
}
