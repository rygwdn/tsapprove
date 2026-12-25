package daemon

// Model-trace validation: emit a real daemon trace, replay it as a behavior
// of spec/tsapprove.qnt, and let Apalache check every step against the
// compiled model.  This needs Quint and Apalache (a JVM), so it is gated:
//
//	TSAPPROVE_TRACE=1 go test -run TestTraceValidatesAgainstModel -v ./internal/daemon
//
// It also runs the same check on a deliberately tampered trace and requires
// Apalache to reject it, so a passing run is not vacuous.

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tsapprove/internal/tracecheck"
)

func TestTraceValidatesAgainstModel(t *testing.T) {
	if os.Getenv("TSAPPROVE_TRACE") != "1" {
		t.Skip("set TSAPPROVE_TRACE=1 to run the Apalache trace validation")
	}
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "spec", "tsapprove.qnt")); err != nil {
		t.Skipf("not running from the tsapprove tree: %v", err)
	}
	quint := findTool(t, "QUINT", filepath.Join(root, "spike", "quint", "node_modules", ".bin", "quint"))
	home, _ := os.UserHomeDir()
	apalache := findTool(t, "APALACHE", firstGlob(t, filepath.Join(home, ".quint", "apalache-dist-*", "apalache", "bin", "apalache-mc")))

	// 1. Generate a real daemon trace covering the first-approver bootstrap
	//    enrollment, a console enrollment, approve+execute, expire and deny.
	e := newTestEnv(t, func(cfg *Config) {
		cfg.TracePath = filepath.Join(cfg.StateDir, "trace.ndjson")
		cfg.TTL = 3 * time.Second
	})
	e.start(t)
	key, _ := beginBootstrap(t, e)
	fin, auth, cred := registerWithClaim(t, e, key, "alice", "phone-1")
	if !fin.OK {
		t.Fatalf("bootstrap_finish: %s", fin.Error)
	}
	credID, err := hex.DecodeString(fin.CredID)
	if err != nil {
		t.Fatalf("bad cred id: %v", err)
	}
	en := enrolled{auth: auth, cred: cred, id: credID}
	// Align the helper's device with the bootstrap enrollment so approvals
	// present the bound pair.
	e.device = "phone-1"
	// A console enrollment of a second approver, so the trace covers both
	// enrollment paths.
	if e2 := e.enroll(t, "bob"); e2.id == nil {
		t.Fatal("console enroll produced no credential")
	}

	sub1 := e.submit(t, []string{"/bin/echo", "trace"})
	if !sub1.OK {
		t.Fatalf("submit 1: %s", sub1.Error)
	}
	app := e.approve(t, sub1.ID, en, "alice", e.assertion(t, sub1.ID, en, "alice"))
	if !app.OK {
		t.Fatalf("approve: %s", app.Error)
	}
	e.wait(t, sub1.ID)

	sub2 := e.submit(t, []string{"/bin/echo", "expire"})
	if !sub2.OK {
		t.Fatalf("submit 2: %s", sub2.Error)
	}
	e.clock.Advance(5 * time.Second)
	e.store.ExpireSweep()

	sub3 := e.submit(t, []string{"/bin/echo", "deny"})
	if !sub3.OK {
		t.Fatalf("submit 3: %s", sub3.Error)
	}
	deny := e.srv.handle(userPeer(), Request{Method: MethodDeny, ID: sub3.ID, Identity: "alice", Device: e.device})
	if !deny.OK {
		t.Fatalf("deny: %s", deny.Error)
	}

	raw, err := os.ReadFile(e.cfg.TracePath)
	if err != nil {
		t.Fatal(err)
	}
	events, err := tracecheck.ParseEvents(raw)
	if err != nil {
		t.Fatal(err)
	}
	states, actions, err := tracecheck.ReplaySteps(events)
	if err != nil {
		t.Fatalf("trace does not replay against the model: %v", err)
	}
	mod, err := tracecheck.RenderTLA(states, actions)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("replayed %d events into %d model states / %d actions", len(events), len(states), len(actions))

	// 2. Compile the Quint model to TLA+ once.
	dir := t.TempDir()
	out, err := runTool(t, root, quint, "compile", "--target=tlaplus", "spec/tsapprove.qnt")
	if err != nil {
		t.Fatalf("quint compile: %v\n%s", err, out)
	}
	tla := moduleFromCompile(t, out)
	if err := os.WriteFile(filepath.Join(dir, "tsapprove.tla"), []byte(tla), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. The genuine trace must check.
	writeFile(t, filepath.Join(dir, "TraceCheck.tla"), mod)
	genuine := runApalache(t, dir, apalache, len(states), "TraceCheck.tla")
	if !strings.Contains(genuine, "EXITCODE: OK") {
		t.Fatalf("Apalache rejected the genuine trace:\n%s", tail(genuine, 4000))
	}
	t.Log("Apalache accepted the genuine trace")

	// 4. Tamper with one transition's post-state: it must be rejected.
	tampered := append([]tracecheck.ModelState(nil), states...)
	tamperedActions := append([]string(nil), actions...)
	idx := -1
	for i := 1; i < len(tampered) && idx < 0; i++ {
		if len(tampered[i].Consumed) > 0 {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("no state with a consumed record to tamper with")
	}
	tampered[idx].Consumed = map[int]bool{}
	badMod, err := tracecheck.RenderTLA(tampered, tamperedActions)
	if err != nil {
		t.Fatal(err)
	}
	badMod = strings.Replace(badMod, "MODULE TraceCheck", "MODULE Tampered", 1)
	writeFile(t, filepath.Join(dir, "Tampered.tla"), badMod)
	bad := runApalache(t, dir, apalache, len(tampered), "Tampered.tla")
	if strings.Contains(bad, "EXITCODE: OK") {
		t.Fatalf("Apalache accepted the tampered trace:\n%s", tail(bad, 4000))
	}
	t.Logf("Apalache rejected the tampered trace (state %d)", idx+1)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findTool(t *testing.T, env, fallback string) string {
	t.Helper()
	if v := os.Getenv(env); v != "" {
		return v
	}
	if fallback != "" {
		if _, err := os.Stat(fallback); err == nil {
			return fallback
		}
	}
	name := strings.ToLower(env)
	if env == "APALACHE" {
		name = "apalache-mc"
	}
	if v, err := exec.LookPath(name); err == nil {
		return v
	}
	t.Skipf("%s is not set and was not found via fallback %q or PATH", env, fallback)
	return ""
}

func firstGlob(t *testing.T, pattern string) string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return ""
	}
	return matches[0]
}

func runTool(t *testing.T, dir, name string, args ...string) (string, error) {
	t.Helper()
	// Apalache's type checker alone can take several minutes on the full
	// model (39 variables), so the tool budget is generous.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = apalacheEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runApalache(t *testing.T, dir, apalache string, length int, file string) string {
	t.Helper()
	out, err := runTool(t, dir, apalache, "check",
		"--init=Init", "--next=Next", "--inv=AllInv",
		"--length="+strconv.Itoa(length), file)
	if err != nil && !strings.Contains(out, "EXITCODE") {
		t.Fatalf("apalache did not run: %v\n%s", err, out)
	}
	return out
}

func apalacheEnv() []string {
	home, _ := os.UserHomeDir()
	jre := filepath.Join(home, "workspace", "tools", "jre", "Contents", "Home", "bin")
	path := os.Getenv("PATH")
	if _, err := os.Stat(filepath.Join(jre, "java")); err == nil && !strings.HasPrefix(path, jre+":") {
		path = jre + ":" + path
	}
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "PATH="+path)
}

func moduleFromCompile(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(out, "\n")
	start, end := -1, -1
	for i, line := range lines {
		if start < 0 && strings.Contains(line, "MODULE tsapprove") {
			start = i
		}
		if strings.HasPrefix(line, "====") {
			end = i
		}
	}
	if start < 0 || end < start {
		t.Fatalf("could not find the TLA+ module in quint output:\n%s", tail(out, 2000))
	}
	return strings.Join(lines[start:end+1], "\n") + "\n"
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}
