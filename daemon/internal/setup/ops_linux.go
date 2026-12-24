//go:build linux

package setup

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// LinuxOps performs the system operations with fixed util-linux/debian
// commands (groupadd, useradd, usermod, systemctl). Every invocation takes
// names and numeric IDs only — never secret material — and every path
// argument comes from the resolved targets.
//
// Honest status: implemented against the documented interfaces, NOT
// exercised live here (a real run would change the system). The read-only
// lookups run unprivileged and were exercised.
type LinuxOps struct{}

func (LinuxOps) GOOS() string { return "linux" }

func (LinuxOps) LookupGroup(name string) (uint32, bool, error) {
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

func (LinuxOps) CreateGroup(name string, gid uint32) (uint32, error) {
	args := []string{"--system"}
	if gid != 0 {
		args = append(args, "-g", strconv.FormatUint(uint64(gid), 10))
	}
	args = append(args, name)
	if out, err := exec.Command("/usr/sbin/groupadd", args...).CombinedOutput(); err != nil {
		return 0, fmt.Errorf("groupadd %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	created, ok, err := LinuxOps{}.LookupGroup(name)
	if err != nil || !ok {
		return 0, fmt.Errorf("groupadd created %s but it does not read back (err %v, ok %v)", name, err, ok)
	}
	return created, nil
}

func (LinuxOps) LookupUser(name string) (uint32, uint32, bool, error) {
	u, err := user.Lookup(name)
	if isUnknownUser(err) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, false, fmt.Errorf("user %s has non-numeric uid %q", name, u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, false, fmt.Errorf("user %s has non-numeric gid %q", name, u.Gid)
	}
	return uint32(uid), uint32(gid), true, nil
}

// CreateUser provisions a no-login system service account (useradd --system,
// shell /usr/sbin/nologin, home under the state root). NOT exercised live.
func (LinuxOps) CreateUser(name string, home string) (uint32, uint32, error) {
	gid, ok, err := LinuxOps{}.LookupGroup(DefaultGroupName)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("primary group %s must exist before creating user %s (err %v, ok %v)", DefaultGroupName, name, err, ok)
	}
	args := []string{"--system", "--no-create-home", "--home-dir", home,
		"--gid", strconv.FormatUint(uint64(gid), 10), "--shell", "/usr/sbin/nologin", name}
	if out, err := exec.Command("/usr/sbin/useradd", args...).CombinedOutput(); err != nil {
		return 0, 0, fmt.Errorf("useradd %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	uid, ugid, ok, err := LinuxOps{}.LookupUser(name)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("useradd created %s but it does not read back (err %v, ok %v)", name, err, ok)
	}
	return uid, ugid, nil
}

func (LinuxOps) AddUserToGroup(userToAdd, group string) error {
	if out, err := exec.Command("/usr/sbin/usermod", "-aG", group, userToAdd).CombinedOutput(); err != nil {
		return fmt.Errorf("usermod -aG %s %s: %v: %s", group, userToAdd, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (LinuxOps) OwnPath(path string, uid, gid uint32) error {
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

func (LinuxOps) RestartService(goos, label, definitionPath string) error {
	if goos != "linux" {
		return fmt.Errorf("linux ops cannot restart %s services", goos)
	}
	if out, err := exec.Command("/usr/bin/systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("/usr/bin/systemctl", "restart", label+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %v: %s", label, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (LinuxOps) ServiceRunning(goos, label string) (bool, error) {
	if goos != "linux" {
		return false, fmt.Errorf("linux ops cannot query %s services", goos)
	}
	err := exec.Command("/usr/bin/systemctl", "is-active", "--quiet", label+".service").Run()
	return err == nil, nil
}

// RunningBinaryStale compares the executable inode held by the running
// process with the installed executable. /proc preserves the old inode after
// an atomic replacement, including the " (deleted)" case.
func (LinuxOps) RunningBinaryStale(goos, label, binary string) (bool, error) {
	if goos != "linux" {
		return false, fmt.Errorf("linux ops cannot inspect %s services", goos)
	}
	out, err := exec.Command("/usr/bin/systemctl", "show", "--property=MainPID", "--value", label+".service").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("systemctl show %s MainPID: %v: %s", label, err, strings.TrimSpace(string(out)))
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		return false, nil // legacy/inactive service has no inspectable process
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false, nil // process exited during inspection; service status handles it
	}
	installed, err := os.Stat(binary)
	if err != nil {
		return false, fmt.Errorf("stat installed binary %s: %w", binary, err)
	}
	return !os.SameFile(running, installed), nil
}

func (LinuxOps) RegisterService(goos, label, definitionPath string) error {
	if goos != "linux" {
		return fmt.Errorf("linux ops cannot register %s services", goos)
	}
	// The unit must already be staged in the systemd directory by setup
	// itself; enable --now is the deliberate activation step.
	if out, err := exec.Command("/usr/bin/systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("/usr/bin/systemctl", "enable", "--now", label+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s: %v: %s", label, err, strings.TrimSpace(string(out)))
	}
	return nil
}
