//go:build darwin || linux

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"tsapprove/internal/setup"
)

type loginChildRequest struct {
	Plan     setup.Plan
	StateDir string
}

type loginChildResponse struct {
	Result setup.LoginResult
	Error  string
}

func loginChildSysProcAttr(p setup.Plan) *syscall.SysProcAttr {
	groups := []uint32{p.UIGID}
	if p.UIGroupGID != p.UIGID {
		groups = append(groups, p.UIGroupGID)
	}
	return &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid:    p.UIUID,
		Gid:    p.UIGID,
		Groups: groups,
	}}
}

// runLoginAsUIUser re-executes this binary with only the UI account's
// credentials. The child inherits the operator's terminal for the one-time
// sign-in link and returns structured status on a private extra descriptor.
func runLoginAsUIUser(p setup.Plan, stateDir string) (setup.LoginResult, error) {
	request, err := json.Marshal(loginChildRequest{Plan: p, StateDir: stateDir})
	if err != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: encode UI login request: %w", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: create UI login result pipe: %w", err)
	}
	defer r.Close()
	exe, err := os.Executable()
	if err != nil {
		w.Close()
		return setup.LoginResult{}, fmt.Errorf("setup: locate setup executable: %w", err)
	}
	cmd := exec.Command(exe, "__setup-login")
	cmd.Stdin = bytes.NewReader(request)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = loginChildSysProcAttr(p)
	if err := cmd.Start(); err != nil {
		w.Close()
		return setup.LoginResult{}, fmt.Errorf("setup: start UI login helper: %w", err)
	}
	_ = w.Close()
	var response loginChildResponse
	decodeErr := json.NewDecoder(r).Decode(&response)
	waitErr := cmd.Wait()
	if decodeErr != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: read UI login result: %w", decodeErr)
	}
	if response.Error != "" {
		return setup.LoginResult{}, errors.New(response.Error)
	}
	if waitErr != nil {
		return setup.LoginResult{}, fmt.Errorf("setup: UI login helper failed: %w", waitErr)
	}
	return response.Result, nil
}

// SetupLoginChild is an internal re-exec entry point. It accepts only the
// setup plan and state path from stdin and writes its result on fd 3.
func SetupLoginChild() error {
	var request loginChildRequest
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		return fmt.Errorf("setup: decode UI login request: %w", err)
	}
	if request.Plan.UIUID == 0 || uint32(os.Geteuid()) != request.Plan.UIUID {
		return fmt.Errorf("setup: UI login helper is running as uid %d, expected %d", os.Geteuid(), request.Plan.UIUID)
	}
	result, err := loginImplCore(request.Plan, request.StateDir)
	response := loginChildResponse{Result: result}
	if err != nil {
		response.Error = err.Error()
	}
	out := os.NewFile(3, "setup-login-result")
	if out == nil {
		return errors.New("setup: UI login result descriptor is missing")
	}
	defer out.Close()
	if encErr := json.NewEncoder(out).Encode(response); encErr != nil {
		return fmt.Errorf("setup: write UI login result: %w", encErr)
	}
	if err != nil {
		return err
	}
	return nil
}
