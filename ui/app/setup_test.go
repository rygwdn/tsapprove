package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/empty"
)

// ---------------------------------------------------------------- fakes

const testFQDN = "auth-node.example-tailnet.ts.net"

// fakeWatch replays a scripted sequence of ipn.Notify values; once the
// script runs out, Next blocks (like a live IPN bus with no new events)
// until Close or ~2s has passed, then keeps polling.
type fakeWatch struct {
	mu     sync.Mutex
	notes  []ipn.Notify
	done   chan struct{}
	closed int
}

func (w *fakeWatch) Next() (ipn.Notify, error) {
	for {
		w.mu.Lock()
		if len(w.notes) > 0 {
			n := w.notes[0]
			w.notes = w.notes[1:]
			w.mu.Unlock()
			return n, nil
		}
		w.mu.Unlock()
		select {
		case <-w.done:
			return ipn.Notify{}, errors.New("watch closed")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (w *fakeWatch) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed++
	close(w.done)
	return nil
}

func (w *fakeWatch) push(n ipn.Notify) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.notes = append(w.notes, n)
}

// fakeClient is the offline RegistrationClient.
type fakeClient struct {
	mu        sync.Mutex
	status    *ipnstate.Status
	startLog  int
	startErr  error
	watchErr  error
	watch     *fakeWatch
	urlPrints int
	logLines  []string
}

func (f *fakeClient) StartLoginInteractive(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startLog++
	return f.startErr
}

func (f *fakeClient) WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (IPNWatch, error) {
	if f.watchErr != nil {
		return nil, f.watchErr
	}
	return f.watch, nil
}

func (f *fakeClient) StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

// waitStarted blocks until StartLoginInteractive has been called, so a test
// goroutine never flips the fake status to Running before registerCore has
// read the initial state.
func (f *fakeClient) waitStarted() {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := f.startLog
		f.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *fakeClient) logf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logLines = append(f.logLines, fmt.Sprintf(format, args...))
}

func runningStatus(dns string) *ipnstate.Status {
	st := &ipnstate.Status{BackendState: "Running"}
	if dns != "" {
		st.Self = &ipnstate.PeerStatus{DNSName: dns}
	}
	return st
}

func newFake(dns string, state ipn.State) *fakeClient {
	st := &ipnstate.Status{BackendState: state.String()}
	if dns != "" {
		st.Self = &ipnstate.PeerStatus{DNSName: dns}
	}
	return &fakeClient{
		status: st,
		watch:  &fakeWatch{done: make(chan struct{})},
	}
}

// ---------------------------------------------------------------- tests

func TestRegisterInteractiveHappyPath(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	var out bytes.Buffer
	go func() {
		fc.waitStarted()
		fc.watch.push(ipn.Notify{BrowseToURL: ptr("https://login.tailscale.com/a/secret")})
		fc.mu.Lock()
		fc.status = runningStatus(testFQDN + ".")
		fc.mu.Unlock()
		fc.watch.push(ipn.Notify{LoginFinished: &empty.Message{}})
	}()
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err != nil {
		t.Fatalf("RegisterInteractive: %v", err)
	}
	if fc.startLog != 1 {
		t.Fatalf("StartLoginInteractive called %d times", fc.startLog)
	}
	if got := out.String(); !strings.Contains(got, "https://login.tailscale.com/a/secret") || strings.Count(got, "login.tailscale.com") != 1 {
		t.Fatalf("URL printed wrong (%d): %q", fc.urlPrints, out.String())
	}
	if !strings.Contains(out.String(), testFQDN) {
		t.Fatalf("stdout missing expected FQDN: %q", out.String())
	}
	if fc.watch.closed == 0 {
		t.Fatal("watch not closed")
	}
}

func TestRegisterInteractiveAlreadyRegistered(t *testing.T) {
	fc := newFake(testFQDN+".", ipn.Running)
	var out bytes.Buffer
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err != nil {
		t.Fatalf("RegisterInteractive: %v", err)
	}
	if fc.startLog != 0 {
		t.Fatalf("StartLoginInteractive called on already-registered node (%d)", fc.startLog)
	}
	if !strings.Contains(out.String(), "already registered") {
		t.Fatalf("stdout: %q", out.String())
	}
}

func TestRegisterInteractiveFQDNMismatch(t *testing.T) {
	fc := newFake("other-node.example-tailnet.ts.net.", ipn.Running)
	var out bytes.Buffer
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err == nil {
		t.Fatal("mismatch accepted")
	}
	if !strings.Contains(err.Error(), "other-node.example-tailnet.ts.net") || !strings.Contains(err.Error(), "refusing to serve") {
		t.Fatalf("error: %v", err)
	}
}

func TestRegisterInteractiveNeedsMachineAuth(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	var out bytes.Buffer
	need := ipn.NeedsMachineAuth
	go func() {
		fc.waitStarted()
		fc.watch.push(ipn.Notify{BrowseToURL: ptr("https://login.tailscale.com/a/xyz")})
		fc.watch.push(ipn.Notify{State: &need})
		time.Sleep(50 * time.Millisecond)
		fc.mu.Lock()
		fc.status = runningStatus(testFQDN + ".")
		fc.mu.Unlock()
		fc.watch.push(ipn.Notify{State: stateRunning()})
	}()
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err != nil {
		t.Fatalf("RegisterInteractive: %v", err)
	}
	logs := strings.Join(fc.logLines, "\n")
	if !strings.Contains(logs, "admin console") {
		t.Fatalf("no device-approval guidance: %q", logs)
	}
}

func TestRegisterInteractiveTimeoutBeforeURL(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := RegisterInteractive(ctx, fc, testFQDN, &out, fc.logf)
	if err == nil {
		t.Fatal("timeout not reported")
	}
	if !strings.Contains(err.Error(), "re-run the command") {
		t.Fatalf("no retry guidance: %v", err)
	}
}

func TestRegisterInteractiveTimeoutAfterURL(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)

	var out bytes.Buffer
	go func() {
		fc.watch.push(ipn.Notify{BrowseToURL: ptr("https://login.tailscale.com/a/old")})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := RegisterInteractive(ctx, fc, testFQDN, &out, fc.logf)
	if err == nil {
		t.Fatal("timeout not reported")
	}
	if !strings.Contains(err.Error(), "resumes the login with the same identity") {
		t.Fatalf("no resume guidance: %v", err)
	}
}

func TestRegisterInteractiveErrMessageSurfacedNotFatal(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	var out bytes.Buffer
	msg := "control: some transient backend error"
	go func() {
		fc.waitStarted()
		fc.watch.push(ipn.Notify{ErrMessage: &msg})
		fc.mu.Lock()
		fc.status = runningStatus(testFQDN + ".")
		fc.mu.Unlock()
		fc.watch.push(ipn.Notify{LoginFinished: &empty.Message{}})
	}()
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err != nil {
		t.Fatalf("ErrMessage made the flow fail: %v", err)
	}
	if !strings.Contains(strings.Join(fc.logLines, "\n"), msg) {
		t.Fatalf("ErrMessage not surfaced: %q", fc.logLines)
	}
}

func TestRegisterInteractiveStartLoginFailure(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	fc.startErr = errors.New("login access denied")
	var out bytes.Buffer
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err == nil || !strings.Contains(err.Error(), "login could not be started") {
		t.Fatalf("error: %v", err)
	}
}

func TestRegisterInteractiveWatchFailure(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	fc.watchErr = errors.New("bus unavailable")
	var out bytes.Buffer
	err := RegisterInteractive(context.Background(), fc, testFQDN, &out, fc.logf)
	if err == nil || !strings.Contains(err.Error(), "IPN bus watch") {
		t.Fatalf("error: %v", err)
	}
}

func TestRegisterInteractiveEmptyFQDN(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	err := RegisterInteractive(context.Background(), fc, "", &bytes.Buffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "expected FQDN is required") {
		t.Fatalf("error: %v", err)
	}
}

func TestCheckFQDNTrailingDotAndState(t *testing.T) {
	if err := checkFQDN(runningStatus(testFQDN+"."), testFQDN); err != nil {
		t.Fatalf("trailing dot not stripped: %v", err)
	}
	st := runningStatus("")
	st.BackendState = "NeedsLogin"
	if err := checkFQDN(st, testFQDN); err == nil || !strings.Contains(err.Error(), "not Running") {
		t.Fatalf("non-Running accepted: %v", err)
	}
	st = runningStatus("")
	if err := checkFQDN(st, testFQDN); err == nil || !strings.Contains(err.Error(), "no DNS name") {
		t.Fatalf("missing Self accepted: %v", err)
	}
}

func TestRegisterInteractiveDeriveHappyPath(t *testing.T) {
	fc := newFake("", ipn.NeedsLogin)
	var out bytes.Buffer
	go func() {
		fc.waitStarted()
		fc.watch.push(ipn.Notify{BrowseToURL: ptr("https://login.tailscale.com/a/derive")})
		fc.mu.Lock()
		fc.status = runningStatus(testFQDN + ".")
		fc.mu.Unlock()
		fc.watch.push(ipn.Notify{LoginFinished: &empty.Message{}})
	}()
	fqdn, err := RegisterInteractiveDerive(context.Background(), fc, &out, fc.logf)
	if err != nil {
		t.Fatalf("RegisterInteractiveDerive: %v", err)
	}
	if fqdn != testFQDN {
		t.Fatalf("observed FQDN %q, want %q (trailing dot stripped)", fqdn, testFQDN)
	}
	if fc.startLog != 1 {
		t.Fatalf("StartLoginInteractive called %d times", fc.startLog)
	}
	if !strings.Contains(out.String(), "https://login.tailscale.com/a/derive") {
		t.Fatalf("sign-in URL not printed: %q", out.String())
	}
	if strings.Count(out.String(), "login.tailscale.com") != 1 {
		t.Fatalf("URL printed more than once: %q", out.String())
	}
	if fc.watch.closed == 0 {
		t.Fatal("watch not closed")
	}
}

func TestRegisterInteractiveDeriveAlreadyRegistered(t *testing.T) {
	fc := newFake(testFQDN+".", ipn.Running)
	var out bytes.Buffer
	fqdn, err := RegisterInteractiveDerive(context.Background(), fc, &out, fc.logf)
	if err != nil {
		t.Fatalf("RegisterInteractiveDerive: %v", err)
	}
	if fqdn != testFQDN {
		t.Fatalf("observed FQDN %q, want %q", fqdn, testFQDN)
	}
	if fc.startLog != 0 {
		t.Fatalf("StartLoginInteractive called on already-registered node (%d)", fc.startLog)
	}
	if !strings.Contains(out.String(), "already registered") {
		t.Fatalf("stdout: %q", out.String())
	}
}

func TestRegisterInteractiveDeriveNoDNSName(t *testing.T) {
	fc := newFake("", ipn.Running) // Running but Self.DNSName empty
	var out bytes.Buffer
	// The node waits for MagicDNS to publish the name; with a bounded ctx it
	// times out instead of returning an empty FQDN.
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	_, err := RegisterInteractiveDerive(ctx, fc, &out, nil)
	if err == nil {
		t.Fatal("a Running node without a DNS name must not yield an empty FQDN")
	}
	if !strings.Contains(err.Error(), "DNS name did not arrive") {
		t.Fatalf("want the DNS-name timeout, got %v", err)
	}
}

// ---------------------------------------------------------------- helpers

func ptr(s string) *string { return &s }

func stateRunning() *ipn.State {
	s := ipn.Running
	return &s
}

// seqClient returns a scripted sequence of statuses; the last one repeats.
type seqClient struct {
	mu       sync.Mutex
	sts      []*ipnstate.Status
	i        int
	startLog int
}

func (c *seqClient) StartLoginInteractive(context.Context) error {
	c.startLog++
	return nil
}
func (c *seqClient) WatchIPNBus(context.Context, ipn.NotifyWatchOpt) (IPNWatch, error) {
	return &fakeWatch{done: make(chan struct{})}, nil
}
func (c *seqClient) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.sts[c.i]
	if c.i < len(c.sts)-1 {
		c.i++
	}
	return st, nil
}

// TestAwaitDNSNameWaitsForMagicDNS: a node reports Running a few seconds
// before its DNS name is published; setup must wait for the name rather than
// failing with "no DNS name yet".
func TestAwaitDNSNameWaitsForMagicDNS(t *testing.T) {
	c := &seqClient{sts: []*ipnstate.Status{
		{BackendState: ipn.Running.String(), Self: &ipnstate.PeerStatus{}},
		{BackendState: ipn.Running.String(), Self: &ipnstate.PeerStatus{}},
		runningStatus(testFQDN),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := awaitDNSName(ctx, c, c.sts[0])
	if err != nil {
		t.Fatalf("awaitDNSName: %v", err)
	}
	if got := strings.TrimSuffix(st.Self.DNSName, "."); got != testFQDN {
		t.Fatalf("got %q, want %q", got, testFQDN)
	}
}

func TestAwaitDNSNameTimesOut(t *testing.T) {
	c := &seqClient{sts: []*ipnstate.Status{{BackendState: ipn.Running.String(), Self: &ipnstate.PeerStatus{}}}}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if _, err := awaitDNSName(ctx, c, c.sts[0]); err == nil || !strings.Contains(err.Error(), "DNS name did not arrive") {
		t.Fatalf("want timeout error, got %v", err)
	}
}

// TestRegisterInteractiveDeriveReusesSavedLogin: a node with saved auth
// reports Starting briefly before Running; that must not trigger
// StartLoginInteractive (which would force a fresh sign-in link).
func TestRegisterInteractiveDeriveReusesSavedLogin(t *testing.T) {
	c := &seqClient{sts: []*ipnstate.Status{
		{BackendState: ipn.Starting.String()},
		{BackendState: ipn.Starting.String()},
		runningStatus(testFQDN),
	}}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fqdn, err := RegisterInteractiveDerive(ctx, c, &out, nil)
	if err != nil {
		t.Fatalf("RegisterInteractiveDerive: %v", err)
	}
	if fqdn != testFQDN {
		t.Fatalf("fqdn %q, want %q", fqdn, testFQDN)
	}
	if c.startLog != 0 {
		t.Fatalf("StartLoginInteractive called %d times on a node with saved auth", c.startLog)
	}
	if !strings.Contains(out.String(), "reusing the saved login") {
		t.Fatalf("stdout: %q", out.String())
	}
}
