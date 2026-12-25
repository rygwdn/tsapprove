package daemon

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeScript creates an executable shell script under dir and returns its path.
func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestArgvZeroMustBeAbsolute(t *testing.T) {
	for _, argv := range [][]string{{"echo", "hi"}, {"./tool"}, {"bin/sh", "-c", "true"}} {
		if _, err := argvBytes(argv); err == nil {
			t.Errorf("argvBytes(%q) accepted a relative executable", argv)
		}
	}
	if _, err := argvBytes([]string{"/bin/echo", "hi"}); err != nil {
		t.Errorf("argvBytes with an absolute executable: %v", err)
	}
}

func TestSubmitRejectsRelativeExecutable(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, argv := range [][]string{{"echo", "hi"}, {"./run.sh"}} {
		sub := e.submit(t, argv)
		if sub.OK {
			t.Fatalf("submit accepted a relative executable %q", argv[0])
		}
		if !strings.Contains(sub.Error, "absolute") {
			t.Fatalf("submit error %q does not mention the absolute-path requirement", sub.Error)
		}
	}
}

func TestInspectExecutableRootOwnedAndUserWritable(t *testing.T) {
	// A system binary is root-owned with a root-only path chain.
	sys, err := InspectExecutable("/bin/echo")
	if err != nil {
		t.Fatalf("InspectExecutable(/bin/echo): %v", err)
	}
	if !sys.RootOnlyWritable {
		t.Errorf("/bin/echo should be root-only writable, reason: %s", sys.NotRootOnlyReason)
	}
	if w := sys.Warning(); w != "" {
		t.Errorf("/bin/echo warning should be empty, got %q", w)
	}

	// A script in a user-owned temp directory is not root-only writable.
	dir := t.TempDir()
	script := writeScript(t, dir, "run.sh", "echo hi")
	got, err := InspectExecutable(script)
	if err != nil {
		t.Fatalf("InspectExecutable(script): %v", err)
	}
	if got.RootOnlyWritable {
		t.Error("a user-owned temp script must not be root-only writable")
	}
	if got.Warning() == "" {
		t.Error("a user-writable executable must produce a warning")
	}
	if got.UID != uint32(os.Getuid()) {
		t.Errorf("captured uid %d, want %d", got.UID, os.Getuid())
	}
	if got.Mode&0o111 == 0 {
		t.Errorf("captured mode %04o has no execute bit", got.Mode)
	}
}

func TestInspectExecutableResolvesSymlink(t *testing.T) {
	dir := t.TempDir()
	real := writeScript(t, dir, "real.sh", "echo real")
	link := filepath.Join(dir, "link.sh")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	id, err := InspectExecutable(link)
	if err != nil {
		t.Fatalf("InspectExecutable(link): %v", err)
	}
	wantResolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	if id.RequestedPath != link {
		t.Errorf("RequestedPath = %q, want %q", id.RequestedPath, link)
	}
	if id.ResolvedPath != wantResolved {
		t.Errorf("ResolvedPath = %q, want %q", id.ResolvedPath, wantResolved)
	}
	// The symlink and its target name the same file.
	direct, err := InspectExecutable(real)
	if err != nil {
		t.Fatal(err)
	}
	if !id.Same(direct) {
		t.Errorf("symlink identity %s differs from target %s", id.describe(), direct.describe())
	}
}

func TestInspectExecutableRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	if _, err := InspectExecutable(dir); err == nil {
		t.Error("InspectExecutable accepted a directory")
	}
	if _, err := InspectExecutable("echo"); err == nil {
		t.Error("InspectExecutable accepted a relative path")
	}
	if _, err := InspectExecutable(filepath.Join(dir, "missing")); err == nil {
		t.Error("InspectExecutable accepted a missing file")
	}
}

func TestPendingCarriesExecutableWarning(t *testing.T) {
	e := newTestEnv(t, nil)
	dir := t.TempDir()
	script := writeScript(t, dir, "warn.sh", "echo warn")
	sub := e.submit(t, []string{script})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	pend := e.srv.handle(rootPeer(), Request{Method: MethodPending})
	if !pend.OK || len(pend.Pending) != 1 {
		t.Fatalf("pending: ok=%v count=%d", pend.OK, len(pend.Pending))
	}
	info := pend.Pending[0]
	if info.Executable == nil {
		t.Fatal("pending info has no executable identity")
	}
	if info.Executable.RootOnlyWritable {
		t.Error("user-writable script reported as root-only writable")
	}
	if info.Executable.Warning == "" {
		t.Error("pending info has no warning for a user-writable executable")
	}
	if info.Executable.ResolvedPath == "" || info.Executable.RequestedPath != script {
		t.Errorf("executable paths: requested=%q resolved=%q", info.Executable.RequestedPath, info.Executable.ResolvedPath)
	}

	// A root-owned system binary has no warning.
	sub2 := e.submit(t, []string{"/bin/echo", "fine"})
	if !sub2.OK {
		t.Fatalf("submit /bin/echo: %s", sub2.Error)
	}
	pend = e.srv.handle(rootPeer(), Request{Method: MethodPending})
	for _, p := range pend.Pending {
		if p.ID == sub2.ID {
			if p.Executable == nil || !p.Executable.RootOnlyWritable || p.Executable.Warning != "" {
				t.Errorf("/bin/echo executable info = %+v, want root-only with no warning", p.Executable)
			}
		}
	}
}

func TestExecutableUnchangedRuns(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	dir := t.TempDir()
	script := writeScript(t, dir, "ok.sh", "echo original")
	sub := e.submit(t, []string{script})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	ap := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice"))
	if !ap.OK {
		t.Fatalf("approve: %s", ap.Error)
	}
	snap := e.wait(t, sub.ID)
	if snap.RunError != "" {
		t.Fatalf("run error: %s", snap.RunError)
	}
	if got := strings.TrimSpace(string(snap.Stdout)); got != "original" {
		t.Errorf("stdout = %q, want %q", got, "original")
	}
}

func TestExecutableSwapRefusedAtExecution(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	dir := t.TempDir()
	script := writeScript(t, dir, "swap.sh", "echo original")
	sub := e.submit(t, []string{script})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	// Replace the executable with a different file (new inode) after
	// submission and before approval.
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	writeScript(t, dir, "swap.sh", "echo swapped")
	ap := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice"))
	if !ap.OK {
		t.Fatalf("approve: %s", ap.Error)
	}
	snap := e.wait(t, sub.ID)
	if !strings.Contains(snap.RunError, "executable changed after approval") {
		t.Fatalf("RunError = %q, want an executable-changed refusal", snap.RunError)
	}
	if len(snap.Stdout) != 0 {
		t.Errorf("swapped executable ran: stdout = %q", snap.Stdout)
	}
	if snap.ExitCode == nil || *snap.ExitCode != -1 {
		t.Errorf("ExitCode = %v, want -1", snap.ExitCode)
	}
}

func TestExecutableContentModifiedRefused(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	dir := t.TempDir()
	script := writeScript(t, dir, "edit.sh", "echo original")
	sub := e.submit(t, []string{script})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	// Same inode, different content: rewrite the file in place.
	f, err := os.OpenFile(script, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("#!/bin/sh\necho modified in place and longer\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	ap := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice"))
	if !ap.OK {
		t.Fatalf("approve: %s", ap.Error)
	}
	snap := e.wait(t, sub.ID)
	if !strings.Contains(snap.RunError, "executable changed after approval") {
		t.Fatalf("RunError = %q, want an executable-changed refusal", snap.RunError)
	}
	if len(snap.Stdout) != 0 {
		t.Errorf("modified executable ran: stdout = %q", snap.Stdout)
	}
}

func TestVerifyExecutableDetectsRetargetedSymlink(t *testing.T) {
	e := newTestEnv(t, nil)
	dir := t.TempDir()
	a := writeScript(t, dir, "a.sh", "echo a")
	b := writeScript(t, dir, "b.sh", "echo b")
	link := filepath.Join(dir, "tool")
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	sub := e.submit(t, []string{link})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	id, err := hex.DecodeString(sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.VerifyExecutable(id); err != nil {
		t.Fatalf("unchanged executable rejected: %v", err)
	}
	// Retarget the symlink to a different file.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b, link); err != nil {
		t.Fatal(err)
	}
	if err := e.store.VerifyExecutable(id); err == nil {
		t.Fatal("retargeted symlink was accepted")
	}
}

func TestVerifyExecutableDetectsSwappedDirectory(t *testing.T) {
	e := newTestEnv(t, nil)
	dir := t.TempDir()
	sub := filepath.Join(dir, "bin")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	writeScript(t, sub, "tool.sh", "echo one")
	tool := filepath.Join(sub, "tool.sh")
	res := e.submit(t, []string{tool})
	if !res.OK {
		t.Fatalf("submit: %s", res.Error)
	}
	id, err := hex.DecodeString(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Swap the whole directory for a new one holding a same-named file.
	old := sub + ".old"
	if err := os.Rename(sub, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	writeScript(t, sub, "tool.sh", "echo one")
	if err := e.store.VerifyExecutable(id); err == nil {
		t.Fatal("swapped directory was accepted")
	}
}
