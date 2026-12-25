package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"tsapprove/internal/core"
)

// ---------------------------------------------------------------- harness

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type testEnv struct {
	cfg    Config
	clock  *fakeClock
	audit  *Auditor
	trace  *Trace
	store  *Store
	wa     *WebAuthn
	srv    *Server
	cancel context.CancelFunc
	device string // the stable device ID helpers present on approve/enroll
}

// shortSocketDir keeps the unix socket path under the platform's ~104 byte
// limit (t.TempDir can be long on macOS).
func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "tsa-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newTestEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	return newTestEnvRunner(t, mutate, ExecRunner{})
}

// newTestEnvRunner is newTestEnv with an injectable Runner, for tests that
// need to hold a command in flight (concurrency-bound tests).
func newTestEnvRunner(t *testing.T, mutate func(*Config), runner Runner) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.SocketPath = filepath.Join(shortSocketDir(t), "control.sock")
	cfg.StateDir = dir
	cfg.AuditPath = filepath.Join(dir, "audit.log")
	cfg.CredsPath = filepath.Join(dir, "creds.json")
	cfg.HostStableID = bytes.Repeat([]byte{7}, 32)
	cfg.MaxPending = 8
	cfg.MaxOutputBytes = 1024
	cfg.ExecTimeout = 5 * time.Second
	cfg.SweepInterval = time.Hour
	// The harness predates TSA-06: the single test uid owns the whole
	// table here, so admission keeps its historical semantics. Bounds
	// tests opt into tighter values through mutate.
	cfg.PendingReserve = 0
	cfg.MaxPendingPerUID = cfg.MaxPending
	gid := uint32(os.Getgid())
	cfg.SocketGID, cfg.ApproverGID = gid, gid
	// The test process acts as the provisioned UI account: the exact kernel
	// uid the config names. When run as root, root passes every gate anyway,
	// so any nonzero uid keeps the config valid.
	cfg.UIUID = uint32(os.Getuid())
	if cfg.UIUID == 0 {
		cfg.UIUID = 59999
	}
	cfg.RPID = "approve.example.ts.net"
	cfg.Origin = "https://approve.example.ts.net"
	cfg.Policy = core.Policy{RequiredRole: "approver", Identities: []string{"alice"}}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	clk := &fakeClock{t: time.Unix(1700000000, 0)}

	audit, err := OpenAuditor(cfg.AuditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	trace, err := OpenTrace(cfg.TracePath, clk.Now)
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	store, err := NewStore(cfg, audit, trace, clk.Now, runner)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	wa, err := NewWebAuthn(cfg, store)
	if err != nil {
		t.Fatalf("webauthn: %v", err)
	}
	srv := NewServer(cfg, store, wa, audit, trace, clk.Now)
	e := &testEnv{cfg: cfg, clock: clk, audit: audit, trace: trace, store: store, wa: wa, srv: srv, device: "device-alpha"}
	t.Cleanup(func() {
		if e.cancel != nil {
			e.cancel()
		}
		_ = e.srv.Close()
		_ = e.audit.Close()
		_ = e.trace.Close()
	})
	return e
}

func (e *testEnv) start(t *testing.T) {
	t.Helper()
	if err := e.srv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go func() { _ = e.srv.Serve(ctx) }()
}

func rootPeer() PeerCred {
	gid := uint32(os.Getgid())
	return PeerCred{UID: 0, GID: gid, Groups: []uint32{gid}}
}

func userPeer() PeerCred {
	gid := uint32(os.Getgid())
	return PeerCred{UID: uint32(os.Getuid()), GID: gid, Groups: []uint32{gid}}
}

func (e *testEnv) rp() virtualwebauthn.RelyingParty {
	return virtualwebauthn.RelyingParty{Name: "tsapprove", ID: e.cfg.RPID, Origin: e.cfg.Origin}
}

type enrolled struct {
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
	id   []byte
}

// enroll runs a full registration ceremony through the server handler with a
// synthetic root peer.  The credential is bound to (identity, device).
func (e *testEnv) enroll(t *testing.T, identity string) enrolled {
	t.Helper()
	resp := e.srv.handle(rootPeer(), Request{Method: MethodEnrollBegin, Identity: identity, Label: "test key"})
	if !resp.OK {
		t.Fatalf("enroll_begin: %s", resp.Error)
	}
	attOpts, err := virtualwebauthn.ParseAttestationOptions(string(resp.PublicKey))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attResp := virtualwebauthn.CreateAttestationResponse(e.rp(), auth, cred, *attOpts)

	fin := e.srv.handle(rootPeer(), Request{
		Method: MethodEnrollFinish, Identity: identity, Device: e.device,
		Token: resp.Token, Credential: attResp,
	})
	if !fin.OK {
		t.Fatalf("enroll_finish: %s", fin.Error)
	}
	id, _ := hex.DecodeString(fin.CredID)
	return enrolled{auth: auth, cred: cred, id: id}
}

func (e *testEnv) submit(t *testing.T, argv []string) Response {
	t.Helper()
	return e.srv.handle(userPeer(), Request{
		Method: MethodSubmit, Argv: argv, Cwd: e.cfg.StateDir, Reason: "test approval",
	})
}

// assertion produces a WebAuthn assertion for the pending record's challenge.
func (e *testEnv) assertion(t *testing.T, id string, en enrolled, identity string) string {
	t.Helper()
	begin := e.srv.handle(userPeer(), Request{Method: MethodApproveBegin, ID: id, Identity: identity, Device: e.device})
	if !begin.OK {
		t.Fatalf("approve_begin: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	return virtualwebauthn.CreateAssertionResponse(e.rp(), en.auth, en.cred, *assertOpts)
}

func (e *testEnv) approve(t *testing.T, id string, en enrolled, identity, assertion string) Response {
	t.Helper()
	return e.srv.handle(userPeer(), Request{
		Method: MethodApprove, ID: id, Identity: identity, Device: e.device, Assertion: assertion,
	})
}

func (e *testEnv) verifyAudit(t *testing.T) VerifyReport {
	t.Helper()
	rep, err := VerifyAuditOffline(e.cfg.AuditPath, e.wa, e.cfg.HostStableID)
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	return rep
}

// ---------------------------------------------------------------- socket client

type sockClient struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialClient(t *testing.T, path string) *sockClient {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return &sockClient{conn: c, r: bufio.NewReader(c)}
}

func (c *sockClient) raw(t *testing.T, line string) Response {
	t.Helper()
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	respLine, err := c.r.ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(respLine), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (%q)", err, respLine)
	}
	return resp
}

func (c *sockClient) next(t *testing.T) Response {
	t.Helper()
	line, err := c.r.ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (%q)", err, line)
	}
	return resp
}

func (c *sockClient) call(t *testing.T, req Request) Response {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return c.raw(t, string(b))
}

// ---------------------------------------------------------------- end to end

func TestSocketWatchCatchupAndChanges(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	c := dialClient(t, e.cfg.SocketPath)
	first := c.call(t, Request{Method: MethodWatch})
	if !first.OK || !first.Changed {
		t.Fatalf("watch catch-up = %+v, want changed invalidation", first)
	}
	if resp := e.submit(t, []string{"/bin/echo", "event"}); !resp.OK {
		t.Fatalf("submit: %s", resp.Error)
	}
	next := c.next(t)
	if !next.OK || !next.Changed {
		t.Fatalf("watch event = %+v, want changed invalidation", next)
	}
	if next.ID != "" || next.Rendered != "" || next.Error != "" {
		t.Fatalf("watch exposed details: %+v", next)
	}
}

func TestSyntheticCeremonyOverSocket(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	en := e.enroll(t, "alice")

	c := dialClient(t, e.cfg.SocketPath)
	sub := c.call(t, Request{Method: MethodSubmit, Argv: []string{"/bin/echo", "approved"}, Cwd: e.cfg.StateDir, Reason: "e2e"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	if sub.Challenge == "" || sub.Statement == "" || sub.Rendered == "" {
		t.Fatalf("submit response is missing statement data: %+v", sub)
	}

	begin := c.call(t, Request{Method: MethodApproveBegin, ID: sub.ID, Identity: "alice", Device: e.device})
	if !begin.OK {
		t.Fatalf("approve_begin: %s", begin.Error)
	}
	assertOpts, err := virtualwebauthn.ParseAssertionOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(e.rp(), en.auth, en.cred, *assertOpts)

	app := c.call(t, Request{Method: MethodApprove, ID: sub.ID, Identity: "alice", Device: e.device, Assertion: assertion})
	if !app.OK {
		t.Fatalf("approve: %s (%s)", app.Error, app.Reason)
	}
	res := c.call(t, Request{Method: MethodResult, ID: sub.ID, WaitMS: 5000})
	if !res.OK {
		t.Fatalf("result: %s", res.Error)
	}
	if res.Status != "consumed" {
		t.Fatalf("status = %s, want consumed", res.Status)
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("exit = %v", res.ExitCode)
	}
	out, _ := base64.StdEncoding.DecodeString(res.Stdout)
	if string(out) != "approved\n" {
		t.Fatalf("stdout = %q", out)
	}
	rep := e.verifyAudit(t)
	if rep.Approvals != 1 {
		t.Fatalf("verified %d approvals, want 1", rep.Approvals)
	}
	// The audit must not present the UI-forwarded identity as verified.
	for _, entry := range readAudit(t, e.cfg.AuditPath) {
		if entry.Event == "approve" && entry.Decision == "execute" {
			if entry.IdentitySource != IdentitySourceSocketClaim {
				t.Fatalf("approve audit identity_source = %q, want %q", entry.IdentitySource, IdentitySourceSocketClaim)
			}
		}
	}
}

func TestRemovedIdentityAndOtherDeviceDeniedForBothDecisions(t *testing.T) {
	e := newTestEnv(t, nil)
	e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "pair"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	for _, method := range []string{MethodApproveBegin, MethodDeny} {
		resp := e.srv.handle(userPeer(), Request{Method: method, ID: sub.ID, Identity: "alice", Device: "device-other"})
		if resp.OK {
			t.Fatalf("%s admitted another device", method)
		}
	}
	e.srv.cfg.Policy.Identities = []string{"someone-else"}
	for _, method := range []string{MethodApproveBegin, MethodDeny} {
		resp := e.srv.handle(userPeer(), Request{Method: method, ID: sub.ID, Identity: "alice", Device: e.device})
		if resp.OK {
			t.Fatalf("%s admitted an identity removed from policy", method)
		}
	}
}

func TestCredentialRevocationIsAtomicAndImmediate(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	idHex := hex.EncodeToString(en.id)
	if err := e.store.RevokeCredential(idHex); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, ok := e.store.CredentialByID(en.id); ok {
		t.Fatal("revoked credential remains in memory")
	}
	reopened, err := NewStore(e.cfg, e.audit, e.trace, e.clock.Now, ExecRunner{})
	if err != nil {
		t.Fatalf("reload registry: %v", err)
	}
	if _, ok := reopened.CredentialByID(en.id); ok {
		t.Fatal("revoked credential remains on disk")
	}
	if got := e.srv.handle(rootPeer(), Request{Method: MethodCredRevoke, ID: idHex}); got.OK {
		t.Fatal("second revoke unexpectedly succeeded")
	}
}

func TestOneShotConsumption(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "once"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	first := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice"))
	if !first.OK {
		t.Fatalf("first approve: %s", first.Error)
	}
	e.wait(t, sub.ID)
	second := e.approve(t, sub.ID, en, "alice", `{"dummy":true}`)
	if second.OK {
		t.Fatal("second approve succeeded")
	}
	// Exactly one approve entry with decision execute.
	entries := readAudit(t, e.cfg.AuditPath)
	executed := 0
	for _, entry := range entries {
		if entry.Event == "approve" && entry.Decision == "execute" {
			executed++
		}
	}
	if executed != 1 {
		t.Fatalf("audit has %d execute decisions, want 1", executed)
	}
}

func TestConcurrentApprovalsExecuteOnce(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "race"})
	id, _ := hex.DecodeString(sub.ID)

	var executes int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, v, err := e.store.Approve(id, "alice", "device-alpha", en.id, []byte(`{"synthetic":true}`), nil)
			if err == nil && v.Execute {
				atomic.AddInt32(&executes, 1)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&executes); got != 1 {
		t.Fatalf("%d concurrent approvals executed, want 1", got)
	}
}

func TestExpiry(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "late"})
	e.clock.Advance(e.cfg.TTL + time.Second)
	e.store.ExpireSweep()
	id, _ := hex.DecodeString(sub.ID)
	snap, _ := e.store.Result(id, 0)
	if snap.Status != core.Expired {
		t.Fatalf("status = %s, want expired", snap.Status)
	}
	// An assertion made after expiry must not execute.
	resp := e.approve(t, sub.ID, en, "alice", "")
	if resp.OK {
		t.Fatal("approval after expiry succeeded")
	}
	entries := readAudit(t, e.cfg.AuditPath)
	found := false
	for _, entry := range entries {
		if entry.Event == "expire" {
			found = true
		}
	}
	if !found {
		t.Fatal("no expire audit entry")
	}
}

func TestExpiryAtDispatch(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "must-not-run"})
	assertion := e.assertion(t, sub.ID, en, "alice")
	id, _ := hex.DecodeString(sub.ID)
	_, verdict, err := e.store.Approve(id, "alice", e.device, en.id, []byte(assertion), nil)
	if err != nil || !verdict.Execute {
		t.Fatalf("store approve: verdict=%+v err=%v", verdict, err)
	}
	e.clock.Advance(e.cfg.TTL + time.Second)
	runner := &dispatchTestRunner{}
	e.store.runner = runner
	e.srv.execute(id)
	if runner.called {
		t.Fatal("runner was called after the approval expired")
	}
	snap, _ := e.store.Result(id, 0)
	if snap.ExitCode == nil || *snap.ExitCode != -1 || snap.RunError != "approval expired before command dispatch" {
		t.Fatalf("expired dispatch result = %+v", snap)
	}
}

type dispatchTestRunner struct {
	called  bool
	started chan struct{}
	release chan struct{}
}

func (r *dispatchTestRunner) Run([][]byte, string, [][2]string, time.Duration, int) (ExecResult, error) {
	r.called = true
	if r.started != nil {
		close(r.started)
		<-r.release
	}
	return ExecResult{ExitCode: 0}, nil
}

func TestCloseWaitsForDispatchedCommand(t *testing.T) {
	e := newTestEnv(t, nil)
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "finish"})
	runner := &dispatchTestRunner{started: make(chan struct{}), release: make(chan struct{})}
	e.store.runner = runner
	if err := e.srv.Listen(); err != nil {
		t.Fatal(err)
	}
	if resp := e.approve(t, sub.ID, en, "alice", e.assertion(t, sub.ID, en, "alice")); !resp.OK {
		t.Fatalf("approve: %s", resp.Error)
	}
	select {
	case <-runner.started:
	case <-time.After(time.Second):
		t.Fatal("runner did not start")
	}
	closed := make(chan struct{})
	go func() { _ = e.srv.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned before the command finished")
	case <-time.After(50 * time.Millisecond):
	}
	close(runner.release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not return after the command finished")
	}
	id, _ := hex.DecodeString(sub.ID)
	snap, _ := e.store.Result(id, 0)
	if snap.ExitCode == nil || *snap.ExitCode != 0 {
		t.Fatalf("execution result not recorded before Close returned: %+v", snap)
	}
}

func TestDeny(t *testing.T) {
	e := newTestEnv(t, nil)
	e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "no"})
	resp := e.srv.handle(userPeer(), Request{Method: MethodDeny, ID: sub.ID, Identity: "alice", Device: e.device})
	if !resp.OK {
		t.Fatalf("deny: %s", resp.Error)
	}
	id, _ := hex.DecodeString(sub.ID)
	snap, _ := e.store.Result(id, 0)
	if snap.Status != core.Denied {
		t.Fatalf("status = %s", snap.Status)
	}
}

func TestStoreBroadcastsApprovalChangesToEveryWatcher(t *testing.T) {
	e := newTestEnv(t, nil)
	first, cancelFirst, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("first watch subscription refused")
	}
	defer cancelFirst()
	second, cancelSecond, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("second watch subscription refused")
	}
	defer cancelSecond()
	if resp := e.submit(t, []string{"/bin/echo", "broadcast"}); !resp.OK {
		t.Fatalf("submit: %s", resp.Error)
	}
	for i, ch := range []<-chan struct{}{first, second} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("watcher %d did not receive submit", i)
		}
	}
}

func TestStoreSignalsApprovalChanges(t *testing.T) {
	e := newTestEnv(t, nil)
	changes, unsubscribe, ok := e.store.SubscribeChanges()
	if !ok {
		t.Fatal("watch subscription refused")
	}
	defer unsubscribe()
	select {
	case <-changes:
		t.Fatal("change arrived before a mutation")
	default:
	}
	if resp := e.submit(t, []string{"/bin/echo", "watch"}); !resp.OK {
		t.Fatalf("submit: %s", resp.Error)
	}
	select {
	case <-changes:
	case <-time.After(time.Second):
		t.Fatal("submit did not wake a blocking watcher")
	}
}

// uiMethods is the UI method class: everything the tailnet UI does over the
// socket. All of it is gated on the exact configured kernel uid.
var uiMethods = []string{
	MethodPending, MethodApproveBegin, MethodApprove, MethodDeny,
	MethodBootstrapClaim, MethodBootstrapFin, MethodCredList, MethodWatch,
}

func TestPeerAuthorization(t *testing.T) {
	e := newTestEnv(t, nil)
	gid := uint32(os.Getgid())
	// ui: exactly the configured uid, with no group membership at all —
	// the uid, never a group, is the authority.
	ui := PeerCred{UID: e.cfg.UIUID, GID: gid + 9}
	// member: a socket/approver group member that is not the UI account.
	// Group membership must never reach the UI or admin classes.
	memberUID := e.cfg.UIUID + 1
	if memberUID == 0 {
		memberUID = e.cfg.UIUID - 1
	}
	member := PeerCred{UID: memberUID, GID: gid, Groups: []uint32{gid}}
	// stranger: neither the uid nor the groups.
	strangerUID := uint32(4243)
	if strangerUID == e.cfg.UIUID || strangerUID == memberUID {
		strangerUID = 4244
	}
	stranger := PeerCred{UID: strangerUID, GID: gid + 1, Groups: []uint32{gid + 1}}
	root := PeerCred{UID: 0, GID: gid, Groups: []uint32{gid}}

	for _, m := range uiMethods {
		if !e.srv.authorizePeer(ui, m) {
			t.Errorf("exact-uid peer denied UI method %s", m)
		}
		if e.srv.authorizePeer(member, m) {
			t.Errorf("group member authorized UI method %s (group membership must never grant it)", m)
		}
		if e.srv.authorizePeer(stranger, m) {
			t.Errorf("stranger authorized UI method %s", m)
		}
		if !e.srv.authorizePeer(root, m) {
			t.Errorf("root denied UI method %s", m)
		}
	}

	// Requester class stays open to any peer that reached the socket;
	// per-record ownership is enforced in handleResult, not here.
	for _, m := range []string{MethodPing, MethodSubmit, MethodSubmitStream, MethodResult} {
		for _, pc := range []PeerCred{ui, member, stranger, root} {
			if !e.srv.authorizePeer(pc, m) {
				t.Errorf("requester method %s denied to peer %+v", m, pc)
			}
		}
	}

	// Management class stays root-only, distinct from the UI class: even the
	// exact configured UI uid must not enroll or open the bootstrap window.
	for _, m := range []string{MethodEnrollBegin, MethodEnrollFinish, MethodBootstrapBegin} {
		if e.srv.authorizePeer(ui, m) {
			t.Errorf("UI uid authorized management method %s (root-only)", m)
		}
		if e.srv.authorizePeer(member, m) {
			t.Errorf("group member authorized management method %s (root-only)", m)
		}
		if !e.srv.authorizePeer(root, m) {
			t.Errorf("root denied management method %s", m)
		}
	}
}

// ---------------------------------------------------------------- trust boundary

// TestIdentityClaimCannotBorrowCredential pins the daemon/UI boundary: the
// identity string on the socket is a claim, and claiming an admitted identity
// does not let a caller use another identity's credential.  The assertion is
// scoped to the credentials bound to the claimed identity, so with no
// credential for "bob" alice's assertion is rejected and the record stays
// pending.
func TestIdentityClaimCannotBorrowCredential(t *testing.T) {
	e := newTestEnv(t, func(c *Config) {
		c.Policy.Identities = []string{"alice", "bob"}
	})
	en := e.enroll(t, "alice")
	sub := e.submit(t, []string{"/bin/echo", "not-yet"})
	if !sub.OK {
		t.Fatalf("submit: %s", sub.Error)
	}
	assertion := e.assertion(t, sub.ID, en, "alice")
	resp := e.approve(t, sub.ID, en, "bob", assertion)
	if resp.OK {
		t.Fatal("approval succeeded while claiming an identity with no enrolled credential")
	}
	id, _ := hex.DecodeString(sub.ID)
	snap, ok := e.store.Result(id, 0)
	if !ok || snap.Status != core.Pending {
		t.Fatalf("record after rejected claim: ok=%v status=%v, want pending", ok, snap.Status)
	}
}

func TestListenRejectsUnsafeSocketDir(t *testing.T) {
	e := newTestEnv(t, nil)

	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.SocketPath = filepath.Join(open, "control.sock")
	if err := e.srv.Listen(); err == nil {
		_ = e.srv.Close()
		t.Fatal("Listened in a group/other-writable directory")
	}

	safe := shortSocketDir(t)
	regular := filepath.Join(safe, "control.sock")
	if err := os.WriteFile(regular, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.SocketPath = regular
	if err := e.srv.Listen(); err == nil {
		_ = e.srv.Close()
		t.Fatal("replaced a regular file at the socket path")
	}
	if _, err := os.Stat(regular); err != nil {
		t.Fatalf("regular file was removed: %v", err)
	}
}

func TestCheckPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateFile(path, fi, 0); err == nil {
		t.Fatal("root accepted a group/other-readable file")
	}
	if err := checkPrivateFile(path, fi, 501); err != nil {
		t.Fatalf("unprivileged run rejected the file: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err = os.Stat(path); err != nil {
		t.Fatal(err)
	}
	// A 0600 file is acceptable to a simulated root run only when it is
	// actually root-owned (TSA-13): a test process running as a regular
	// user owns its temp file, so root must refuse it; when the suite
	// itself runs as root, the file really is root-owned and is accepted.
	if err := checkPrivateFile(path, fi, 0); os.Getuid() == 0 && err != nil {
		t.Fatalf("root rejected a 0600 root-owned file: %v", err)
	} else if os.Getuid() != 0 && err == nil {
		t.Fatal("root accepted a 0600 file owned by a non-root uid")
	}
}

// ---------------------------------------------------------------- protocol

func TestSubmitRequiresNonblankReason(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, reason := range []string{"", " ", "\t\n"} {
		resp := e.srv.handle(userPeer(), Request{
			Method: MethodSubmit, Argv: []string{"/bin/echo", "blocked"}, Cwd: e.cfg.StateDir, Reason: reason,
		})
		if resp.OK || !strings.Contains(resp.Error, "reason is required") {
			t.Errorf("reason %q: response = %+v, want required-reason error", reason, resp)
		}
	}
	if got := e.store.PendingList(); len(got) != 0 {
		t.Fatalf("blank reason created %d pending records", len(got))
	}
	resp := e.srv.handle(userPeer(), Request{
		Method: MethodSubmit, Argv: []string{"/bin/echo", "allowed"}, Cwd: e.cfg.StateDir, Reason: "why this needs approval",
	})
	if !resp.OK {
		t.Fatalf("nonblank reason rejected: %s", resp.Error)
	}
}

func TestProtocolStrictness(t *testing.T) {
	good := `{"method":"ping"}`
	if req, err := decodeRequest([]byte(good)); err != nil || req.Method != MethodPing {
		t.Fatalf("good request rejected: %v", err)
	}
	bad := []string{
		`{"method":"ping","unknown":1}`,
		`{"method":"ping","method":"submit"}`,
		`{"method":"ping"} {"method":"ping"}`,
		`{"method":}`,
		`[]`,
		``,
	}
	for _, line := range bad {
		if _, err := decodeRequest([]byte(line)); err == nil {
			t.Errorf("accepted malformed request %q", line)
		}
	}
	if _, err := argvBytes([]string{"/bin/echo", "a\x00b"}); err == nil {
		t.Error("accepted NUL in argv")
	}
	if _, err := argvBytes(nil); err == nil {
		t.Error("accepted empty argv")
	}
	if err := validateCwd("relative"); err == nil {
		t.Error("accepted relative cwd")
	}
	tooMany := make([]string, MaxArgv+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	if _, err := argvBytes(tooMany); err == nil {
		t.Error("accepted too many argv entries")
	}
}

func TestOversizeRequestCloses(t *testing.T) {
	e := newTestEnv(t, nil)
	e.start(t)
	c := dialClient(t, e.cfg.SocketPath)
	huge := `{"method":"submit","reason":"` + strings.Repeat("x", e.cfg.MaxRequestBytes) + `"}`
	resp := c.raw(t, huge)
	if resp.OK {
		t.Fatal("oversize request was accepted")
	}
}

// ---------------------------------------------------------------- exec

func TestExecRunner(t *testing.T) {
	r := ExecRunner{}
	res, err := r.Run([][]byte{[]byte("/bin/echo"), []byte("hi")}, "/tmp", nil, 5*time.Second, 100)
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "hi\n" {
		t.Fatalf("echo: res=%+v err=%v", res, err)
	}
	// No shell: metacharacters are literal arguments.
	res, err = r.Run([][]byte{[]byte("/bin/echo"), []byte("$(id)")}, "/tmp", nil, 5*time.Second, 100)
	if err != nil || string(res.Stdout) != "$(id)\n" {
		t.Fatalf("echo metachar: res=%+v err=%v", res, err)
	}
	// A non-existent binary is a start error, not a shell fallback.
	if _, err := r.Run([][]byte{[]byte("/nonexistent/xyz")}, "/tmp", nil, time.Second, 100); err == nil {
		t.Fatal("expected a start error")
	}
	// Invalid env is refused.
	if _, err := r.Run([][]byte{[]byte("/bin/echo")}, "/tmp", [][2]string{{"A=B", "x"}}, time.Second, 100); err == nil {
		t.Fatal("expected an invalid environment error")
	}
}

func TestExecOutputCapAndTimeout(t *testing.T) {
	r := ExecRunner{}
	self, err := os.Executable()
	if err != nil {
		t.Skip("no test executable path")
	}
	env := [][2]string{
		{"GO_WANT_HELPER_PROCESS", "1"},
		{"HELPER_MODE", "big"},
	}
	res, err := r.Run([][]byte{[]byte(self), []byte("-test.run=TestHelperProcess")}, "/tmp", env, 10*time.Second, 128)
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	if len(res.Stdout) != 128 || !res.Truncated {
		t.Fatalf("cap: len=%d truncated=%v", len(res.Stdout), res.Truncated)
	}
	env[1] = [2]string{"HELPER_MODE", "sleep"}
	start := time.Now()
	res, err = r.Run([][]byte{[]byte(self), []byte("-test.run=TestHelperProcess")}, "/tmp", env, 200*time.Millisecond, 128)
	if err != nil {
		t.Fatalf("timeout helper: %v", err)
	}
	if !res.TimedOut {
		t.Fatal("process was not reported as timed out")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took %v", elapsed)
	}
}

// TestHelperProcess is re-executed by the exec tests; it is not a real test.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("HELPER_MODE") {
	case "big":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("A"), 4096))
	case "sleep":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

// ---------------------------------------------------------------- audit

func TestAuditChainTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	a, err := OpenAuditor(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := a.Append(AuditEntry{Event: "submit", ID: fmt.Sprintf("%d", i), Decision: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	a.Close()
	if _, err := VerifyAudit(path, nil); err != nil {
		t.Fatalf("clean chain rejected: %v", err)
	}
	data, _ := os.ReadFile(path)
	data = bytes.Replace(data, []byte(`"decision":"pending"`), []byte(`"decision":"execute"`), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAudit(path, nil); err == nil {
		t.Fatal("tampered chain verified")
	}
}

func (e *testEnv) wait(t *testing.T, idHex string) Snapshot {
	t.Helper()
	id, err := hex.DecodeString(idHex)
	if err != nil {
		t.Fatal(err)
	}
	snap, ok := e.store.Result(id, 5*time.Second)
	if !ok {
		t.Fatalf("no record %s", idHex)
	}
	return snap
}

func readAudit(t *testing.T, path string) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []AuditEntry
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var e AuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("audit line: %v", err)
		}
		out = append(out, e)
	}
	return out
}

// ---------------------------------------------------------------- config

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	host := strings.Repeat("ab", 32)
	body := `
# local approver
[daemon]
socket = "` + filepath.Join(dir, "s.sock") + `"
state_dir = "` + dir + `"
host_stable_id = "` + host + `"
ttl_seconds = 60
socket_gid = 20
ui_uid = 31

[webauthn]
rp_id = "approve.example.ts.net"
origin = "https://approve.example.ts.net"

[policy]
required_role = "approver"
identities = ["alice", "bob"]
tags = []
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.TTL != time.Minute || cfg.SocketGID != 20 || cfg.UIUID != 31 || len(cfg.Policy.Identities) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if !bytes.Equal(cfg.HostStableID, bytes.Repeat([]byte{0xab}, 32)) {
		t.Fatalf("host id = %x", cfg.HostStableID)
	}
	oldConfig := strings.Replace(body, "ui_uid = 31\n", "", 1)
	if err := os.WriteFile(path, []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "daemon.ui_uid is required") {
		t.Fatalf("config without UI authority did not fail closed: %v", err)
	}
	bad := strings.Replace(body, "ttl_seconds = 60", "ttl_seconds = 60\ntypo_key = 1", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("unknown key accepted: %v", err)
	}
}

// ---------------------------------------------------------------- fuzz

func FuzzProtocolLine(f *testing.F) {
	f.Add([]byte(`{"method":"ping"}`))
	f.Add([]byte(`{"method":"submit","argv":["/bin/echo"],"cwd":"/tmp"}`))
	f.Add([]byte(`{"method":"approve","id":"00","identity":"a","assertion":"{}"}`))
	// TSA-15 hardening seeds: each must be rejected, not crash, not panic.
	f.Add([]byte("{\"method\":\"ping\",\"identity\":\"a\x00b\"}"))                                         // raw NUL
	f.Add([]byte("{\"method\":\"ping\",\"identity\":\"a	b\"}"))                                            // raw control byte
	f.Add([]byte(`{"method":"ping","method":"submit"}`))                                                   // duplicate key
	f.Add([]byte(`{"method":"ping","METHOD":"submit"}`))                                                   // case-folded duplicate
	f.Add([]byte(`{"method":"ping","bogus":true}`))                                                        // unknown field
	f.Add([]byte(`{"method":"ping","reason":"\ud800"}`))                                                   // lone surrogate
	f.Add([]byte("{\"method\":\"ping\",\"reason\":\"" + string(bytes.Repeat([]byte("A"), 1<<20)) + "\"}")) // overlong line
	f.Fuzz(func(t *testing.T, line []byte) {
		if len(line) > 1<<16 {
			return
		}
		req, err := decodeRequest(line)
		if err != nil {
			return
		}
		_ = req
	})
}

func FuzzStatementFields(f *testing.F) {
	f.Add([]byte("host=1;argv=/bin/echo hi;reason=why"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		half := len(blob) / 2
		sp := core.StatementSpec{
			HostStableID: bytes.Repeat([]byte{1}, 32),
			ApprovalID:   bytes.Repeat([]byte{2}, 16),
			Nonce:        bytes.Repeat([]byte{3}, 16),
			IssuedAt:     1, ExpiresAt: 2, RequesterUID: 1,
			Argv:   [][]byte{[]byte("/bin/echo"), blob[:half]},
			Cwd:    []byte("/tmp"),
			Env:    [][2][]byte{{[]byte("A"), blob[half:]}},
			Reason: blob,
		}
		if hasNULBytes(blob) {
			return
		}
		s, err := core.NewStatement(sp)
		if err != nil {
			return
		}
		enc := core.Encode(s)
		back, ok := core.Decode(enc)
		if !ok {
			t.Fatal("kernel encoding did not decode")
		}
		if !bytes.Equal(core.Encode(back), enc) {
			t.Fatal("encode/decode is not stable")
		}
	})
}
