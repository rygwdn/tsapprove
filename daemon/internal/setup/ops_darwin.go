//go:build darwin

package setup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DarwinOps performs the system operations with fixed macOS commands.
// Every invocation takes names and numeric IDs only — never secret material
// and never a user-supplied path — and every path argument comes from the
// resolved targets (the no-arbitrary-writes rule).
//
// Honest status: the group/user/service paths are implemented against the
// documented dseditgroup/dscl/launchctl interfaces but are NOT exercised
// live here (a real run would change the system); the --apply run that does
// exercise them is a deliberate operator action. The read-only lookup paths
// (LookupGroup/LookupUser) run unprivileged and were exercised locally.
type DarwinOps struct{}

func (DarwinOps) GOOS() string { return "darwin" }

func (DarwinOps) LookupGroup(name string) (uint32, bool, error) {
	g, err := user.LookupGroup(name)
	if isUnknownGroup(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("group %s has non-numeric gid %q", name, g.Gid)
	}
	return uint32(gid), true, nil
}

func (DarwinOps) CreateGroup(name string, gid uint32) (uint32, error) {
	// dseditgroup -o create -n . [-i gid] name  (local directory node, root)
	args := []string{"-o", "create", "-n", "."}
	if gid != 0 {
		args = append(args, "-i", strconv.FormatUint(uint64(gid), 10))
	}
	args = append(args, name)
	if out, err := exec.Command("/usr/sbin/dseditgroup", args...).CombinedOutput(); err != nil {
		return 0, fmt.Errorf("dseditgroup create %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	created, ok, err := DarwinOps{}.LookupGroup(name)
	if err != nil || !ok {
		return 0, fmt.Errorf("dseditgroup created %s but it does not read back (err %v, ok %v)", name, err, ok)
	}
	return created, nil
}

// LookupUser reads the local directory node (dscl), not os/user: a
// pure-Go os/user on darwin only sees the flat files, while dscl-created
// accounts live in /var/db/dslocal, so the flat-file lookup never sees the
// account setup just created.
func (DarwinOps) LookupUser(name string) (uint32, uint32, bool, error) {
	out, err := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+name, "UniqueID", "PrimaryGroupID").CombinedOutput()
	if err != nil {
		text := string(out)
		if strings.Contains(text, "eDSRecordNotFound") || strings.Contains(text, "No such key") || strings.Contains(text, "not found") {
			return 0, 0, false, nil
		}
		return 0, 0, false, fmt.Errorf("dscl read %s: %v: %s", name, err, strings.TrimSpace(text))
	}
	var uid, gid uint32
	var gotUID, gotGID bool
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		n, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if perr != nil {
			continue
		}
		switch strings.TrimSpace(k) {
		case "UniqueID":
			uid, gotUID = uint32(n), true
		case "PrimaryGroupID":
			gid, gotGID = uint32(n), true
		}
	}
	if !gotUID {
		// A record with no UniqueID (e.g. left behind by an interrupted
		// creation) cannot own files or run a service; treat it as absent so
		// provisioning completes it.
		return 0, 0, false, nil
	}
	if !gotGID {
		return 0, 0, false, fmt.Errorf("dscl read %s: missing PrimaryGroupID in %q", name, strings.TrimSpace(string(out)))
	}
	return uid, gid, true, nil
}

// CreateUser provisions a system service account with no usable login
// (shell /usr/bin/false) via the local directory node (dscl). NOT exercised
// live here: a real run is a deliberate operator --apply action.
func (DarwinOps) CreateUser(name string, home string) (uint32, uint32, error) {
	gid, ok, err := DarwinOps{}.LookupGroup(DefaultGroupName)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("primary group %s must exist before creating user %s (err %v, ok %v)", DefaultGroupName, name, err, ok)
	}
	uid, err := nextFreeUID()
	if err != nil {
		return 0, 0, err
	}
	for _, kv := range [][2]string{
		{"UniqueID", strconv.FormatUint(uint64(uid), 10)},
		{"PrimaryGroupID", strconv.FormatUint(uint64(gid), 10)},
		{"RealName", "tsapprove UI service"},
		{"UserShell", "/usr/bin/false"},
		{"NFSHomeDirectory", home},
	} {
		args := []string{".", "-create", "/Users/" + name, kv[0], kv[1]}
		if out, err := exec.Command("/usr/bin/dscl", args...).CombinedOutput(); err != nil {
			return 0, 0, fmt.Errorf("dscl create %s %s: %v: %s", name, kv[0], err, strings.TrimSpace(string(out)))
		}
	}
	// A fresh dscl account needs an authentication authority on macOS or it
	// cannot function as a file owner. The one-time randomly generated account secret is random, used
	// once here, and never stored, printed or logged: the account exists to
	// own the UI state dir and run the UI LaunchDaemon (launchd drops to
	// UserName before exec), not to log in.
	pw := make([]byte, 18)
	if _, err := rand.Read(pw); err != nil {
		return 0, 0, fmt.Errorf("generating the one-time account secret: %w", err)
	}
	if out, err := exec.Command("/usr/bin/dscl", ".", "-passwd", "/Users/"+name, hex.EncodeToString(pw)).CombinedOutput(); err != nil {
		return 0, 0, fmt.Errorf("dscl passwd %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	uid, ugid, ok, err := DarwinOps{}.LookupUser(name)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("dscl created %s but it does not read back (err %v, ok %v)", name, err, ok)
	}
	return uid, ugid, nil
}

func (DarwinOps) AddUserToGroup(userToAdd, group string) error {
	args := []string{"-o", "edit", "-n", ".", "-a", userToAdd, "-t", "user", group}
	if out, err := exec.Command("/usr/sbin/dseditgroup", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("dseditgroup add %s to %s: %v: %s", userToAdd, group, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (DarwinOps) OwnPath(path string, uid, gid uint32) error {
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(p, int(uid), int(gid))
	})
	if err != nil {
		return fmt.Errorf("chown %s: %w", path, err)
	}
	return nil
}

func (DarwinOps) RegisterService(goos, label, definitionPath string) error {
	if goos != "darwin" {
		return fmt.Errorf("darwin ops cannot register %s services", goos)
	}
	// The definition must already be staged in the launchd directory by
	// setup itself; bootstrap is the deliberate activation step. Both the
	// root daemon plist and the UI LaunchDaemon (UserName/GroupName set,
	// launchd drops privileges before exec) go through `launchctl bootstrap
	// system` — no gui/<uid> session domain is involved anywhere.
	//
	// Idempotence: an already-bootstrapped service is left alone (launchctl
	// refuses to bootstrap a label twice). This makes re-runs work — a
	// `setup <name>` resume after a login timeout, or a re-run to reopen
	// the first-approver bootstrap window — instead of failing on the
	// second registration. If the definition itself changed since it was
	// bootstrapped (the binary moved), the operator must `launchctl bootout
	// system/<label>` first: setup cannot reload a running service's definition.
	if _, err := exec.Command("/bin/launchctl", "print", "system/"+label).CombinedOutput(); err == nil {
		return nil
	}
	if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", definitionPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap system %s: %v: %s", definitionPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RestartService boots a loaded launchd service out and bootstraps it again
// from its (possibly updated) definition. bootout is asynchronous, so the
// bootstrap is retried briefly.
func (DarwinOps) RestartService(goos, label, definitionPath string) error {
	if goos != "darwin" {
		return fmt.Errorf("darwin ops cannot restart %s services", goos)
	}
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+label).Run()
	var last string
	for i := 0; i < 40; i++ {
		if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", definitionPath).CombinedOutput(); err == nil {
			return nil
		} else {
			last = strings.TrimSpace(string(out))
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("launchctl bootstrap system %s after restart: %s", definitionPath, last)
}

func (DarwinOps) ServiceRunning(goos, label string) (bool, error) {
	if goos != "darwin" {
		return false, fmt.Errorf("darwin ops cannot query %s services", goos)
	}
	_, err := exec.Command("/bin/launchctl", "print", "system/"+label).CombinedOutput()
	if err != nil {
		return false, nil
	}
	return true, nil
}

// RunningBinaryStale uses the launchd process start time as a fallback
// identity check. macOS exposes the executable path but not its vnode identity
// through a stable command interface; a process older than the installed
// binary's modification time necessarily predates that replacement.
func (DarwinOps) RunningBinaryStale(goos, label, binary string) (bool, error) {
	if goos != "darwin" {
		return false, fmt.Errorf("darwin ops cannot inspect %s services", goos)
	}
	out, err := exec.Command("/bin/launchctl", "print", "system/"+label).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("launchctl print system/%s: %v: %s", label, err, strings.TrimSpace(string(out)))
	}
	pid := 0
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if ok && key == "pid" {
			pid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(value, ",")))
			break
		}
	}
	if pid <= 0 {
		return false, nil // legacy or loaded-but-not-running service
	}
	startedText, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "lstart=").Output()
	if err != nil {
		return false, nil // process exited during inspection
	}
	started, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.TrimSpace(string(startedText)), time.Local)
	if err != nil {
		return false, fmt.Errorf("parse start time for service %s pid %d: %w", label, pid, err)
	}
	installed, err := os.Stat(binary)
	if err != nil {
		return false, fmt.Errorf("stat installed binary %s: %w", binary, err)
	}
	return started.Before(installed.ModTime()), nil
}

// nextFreeUID picks an unused uid in the service range (300..499, below the
// first interactive account) by reading the local directory node's user list.
func nextFreeUID() (uint32, error) {
	out, err := exec.Command("/usr/bin/dscl", ".", "-list", "/Users", "UniqueID").CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("dscl list /Users UniqueID: %v: %s", err, strings.TrimSpace(string(out)))
	}
	used := map[uint32]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if n, perr := strconv.ParseUint(fields[1], 10, 32); perr == nil {
			used[uint32(n)] = true
		}
	}
	for uid := uint32(499); uid >= 300; uid-- {
		if !used[uid] {
			return uid, nil
		}
	}
	return 0, errors.New("no free service uid in 300..499")
}
