package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"tsapprove/internal/core"
)

// Server owns the unix socket, the enrollment window, and dispatch.
type Server struct {
	cfg   Config
	store *Store
	wa    *WebAuthn
	audit *Auditor
	trace *Trace
	clock func() time.Time
	peer  func(*net.UnixConn) (PeerCred, error)

	enrollMu    sync.Mutex
	enrollments map[string]*enrollSession
	bootstrap   *bootstrapSession

	ln     net.Listener
	wg     sync.WaitGroup
	closed chan struct{}
	once   sync.Once

	// conns bounds concurrently served connections (TSA-06): a slot is
	// taken on accept and released exactly once when the handler returns,
	// on any path including panic.
	conns chan struct{}
	// live tracks the conns currently being served so Close can unblock
	// every handler immediately instead of waiting out read/write
	// deadlines. Guarded by mu.
	mu   sync.Mutex
	live map[*net.UnixConn]struct{}
	// execSem bounds concurrently running commands; approvals TryAcquire it
	// before consuming a record, so a full capacity rejects (never queues,
	// never blocks shutdown).
	execSem chan struct{}
}

type enrollSession struct {
	identity string
	label    string
	session  *webauthn.SessionData
	expires  time.Time
}

// bootstrapSession is the one live first-approver bootstrap window.  The raw
// key is never stored: only its SHA-256, so neither a memory read nor the
// trace can recover the URL key.  A window is created by bootstrap_begin
// (root over the local socket), claimed by exactly one admitted peer
// connection, and consumed by bootstrap_finish or the TTL, whichever comes
// first.
type bootstrapSession struct {
	keyHash  [32]byte
	identity string
	device   string
	session  *webauthn.SessionData
	expires  time.Time
	claimed  bool
}

// bootstrapWindow is the lifetime of a bootstrap URL/key.  It is short on
// purpose: the operator prints it over SSH and opens it on the phone within
// minutes.  It is not configurable: a long-lived first-approver window is
// worse than a slightly annoying re-run.
const bootstrapWindow = 5 * time.Minute

// bootstrapKeySize is the entropy of the URL key: crypto/rand, opaque,
// base64url-encoded into the #key= fragment.
const bootstrapKeySize = 32

func NewServer(cfg Config, store *Store, wa *WebAuthn, audit *Auditor, trace *Trace, clock func() time.Time) *Server {
	if clock == nil {
		clock = time.Now
	}
	cfg.applyBoundDefaults()
	return &Server{
		cfg: cfg, store: store, wa: wa, audit: audit, trace: trace, clock: clock,
		peer:        peerCredentials,
		enrollments: map[string]*enrollSession{},
		closed:      make(chan struct{}),
		conns:       make(chan struct{}, cfg.MaxConns),
		live:        map[*net.UnixConn]struct{}{},
		execSem:     make(chan struct{}, cfg.MaxConcurrentExec),
	}
}

// Listen binds the socket with mode 0660.  When running as root it is owned by
// root:SocketGID; unprivileged runs keep the caller's ownership (tests).
func (s *Server) Listen() error {
	dir := filepath.Dir(s.cfg.SocketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		// The unprivileged UI runs as a member of SocketGID and must traverse
		// this directory to reach the 0660 socket: root:SocketGID 0750, never
		// group-writable, so no member can unlink or replace the socket.
		if err := os.Chown(dir, 0, int(s.cfg.SocketGID)); err != nil {
			return fmt.Errorf("chown socket directory %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o750); err != nil {
			return fmt.Errorf("chmod socket directory %s: %w", dir, err)
		}
	}
	if err := checkSocketDir(dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.cfg.SocketPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("socket path %s exists and is not a socket (%s); refusing to replace it",
				s.cfg.SocketPath, fi.Mode().Type())
		}
		// Refuse to steal a live socket; remove a stale one.
		c, derr := net.DialTimeout("unix", s.cfg.SocketPath, 250*time.Millisecond)
		if derr == nil {
			c.Close()
			return fmt.Errorf("socket %s is already in use", s.cfg.SocketPath)
		}
		if err := os.Remove(s.cfg.SocketPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := listenUnix(s.cfg.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.cfg.SocketPath, 0o660); err != nil {
		ln.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(s.cfg.SocketPath, 0, int(s.cfg.SocketGID)); err != nil {
			ln.Close()
			return err
		}
	}
	// Post-bind verification (TSA-13): the path we are about to serve must
	// be the socket we just bound, with its final mode and ownership — a
	// swap in the window between bind and this check means someone else
	// owns the endpoint the UI will connect to.
	if fi, err := os.Lstat(s.cfg.SocketPath); err != nil {
		ln.Close()
		return err
	} else if fi.Mode()&os.ModeSocket == 0 {
		ln.Close()
		return fmt.Errorf("socket %s was replaced after bind: it is %s, not a socket", s.cfg.SocketPath, fi.Mode().Type())
	} else if perm := fi.Mode().Perm(); perm != 0o660 {
		ln.Close()
		return fmt.Errorf("socket %s has mode %04o after bind; want 0660", s.cfg.SocketPath, perm)
	} else if os.Geteuid() == 0 {
		uid, okU := fileOwnerUID(fi)
		gid, okG := fileOwnerGID(fi)
		if !okU || uid != 0 || !okG || gid != s.cfg.SocketGID {
			ln.Close()
			return fmt.Errorf("socket %s is owned by uid %d gid %d after bind; want root:%d", s.cfg.SocketPath, uid, gid, s.cfg.SocketGID)
		}
	}
	s.ln = ln
	return nil
}

// Serve accepts connections until Close or the context is cancelled.
// Cancellation closes the listener so Accept unblocks and the accept loop
// exits; Close remains the owner of socket removal and the handler drain.
// Each accepted connection takes one of MaxConns slots; when the capacity
// is exhausted the connection is rejected with an error frame and closed
// immediately, so a dial flood can neither grow goroutines nor hold file
// descriptors.  Transient accept failures (fd exhaustion, aborted
// connections) back off and retry instead of spinning or killing the daemon;
// only a closed listener ends Serve.
func (s *Server) Serve(ctx context.Context) error {
	if s.ln == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.sweepLoop(ctx)
	}()
	go func() {
		defer s.wg.Done()
		select {
		case <-ctx.Done():
			_ = s.ln.Close()
		case <-s.closed:
		}
	}()
	backoff := 50 * time.Millisecond
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			case <-ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Transient accept error: never spin, never die.
			select {
			case <-s.closed:
				return nil
			case <-time.After(backoff):
			}
			if backoff < 2*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 50 * time.Millisecond
		select {
		case s.conns <- struct{}{}:
		default:
			s.rejectConn(conn)
			continue
		}
		u := conn.(*net.UnixConn)
		s.mu.Lock()
		s.live[u] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// Release exactly once, on every exit path including panic.
			defer func() { <-s.conns }()
			defer func() {
				s.mu.Lock()
				delete(s.live, u)
				s.mu.Unlock()
			}()
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "tsapproved: panic serving connection: %v\n", r)
				}
			}()
			// Registered after Close snapshotted the live set: leave
			// immediately so shutdown never waits on this handler.
			select {
			case <-s.closed:
				return
			default:
			}
			s.handleConn(u)
		}()
	}
}

// rejectConn refuses an over-capacity connection: one bounded write so a
// well-behaved client sees why, then close. The write deadline keeps a
// stalled reader from pinning the reject path.
func (s *Server) rejectConn(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte(`{"ok":false,"error":"too many concurrent connections"}` + "\n"))
	_ = conn.Close()
}

// shutdownFlushGrace bounds the wait between the shutdown signal and the
// force-close of still-open connections. Handlers woken by the signal — most
// notably a streaming handler writing the client's terminal frame for an
// already-recorded result — finish their final write inside this window
// rather than into a connection torn down underneath them. It only accrues
// when a handler is genuinely stuck (e.g. an idle client parked in a read);
// the force-close after the grace ends those, as before.
const shutdownFlushGrace = 500 * time.Millisecond

// Close stops accepting, removes the socket, and waits for handlers and
// in-flight executions. Handlers that can finish promptly do so while their
// connection is still open; after the bounded shutdownFlushGrace, every
// remaining connection is force-closed (so no handler waits out a read/write
// deadline) and the drain completes. A listener already closed by context
// cancellation (Serve's shutdown path) is not an error: Close still owns
// socket removal and the drain. It returns promptly even with connections
// held at the concurrency cap: nothing blocks on slots, deadlines, or client
// behaviour beyond the grace.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		close(s.closed)
		if s.ln != nil {
			if lerr := s.ln.Close(); lerr != nil && !errors.Is(lerr, net.ErrClosed) {
				err = lerr
			}
			_ = os.Remove(s.cfg.SocketPath)
		}
		// Handlers woken by s.closed may be mid-write on a live connection
		// (a streaming handler flushing the terminal frame of a result that
		// was already recorded). Closing the connection out from under that
		// write drops the frame: the client reads EOF instead of its result
		// (TestSubmitStreamShutdownDeliversCompletedResult, which raced on
		// loaded runners). Give handlers the bounded grace to finish first;
		// only a handler that cannot finish (an idle client blocked in a
		// read, or a stalled write) is force-closed after it.
		drained := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(drained)
		}()
		select {
		case <-drained:
		case <-time.After(shutdownFlushGrace):
			s.mu.Lock()
			for c := range s.live {
				_ = c.Close()
			}
			s.mu.Unlock()
			s.wg.Wait()
		}
	})
	return err
}

func (s *Server) sweepLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.closed:
			return
		case <-t.C:
			s.store.ExpireSweep()
		}
	}
}

// handleConn serves newline-delimited requests on one connection.
//
// Deadlines are per-operation and reset on every use (TSA-06): a read
// deadline before each request line bounds idle clients, and a fresh write
// deadline before each response bounds stalled readers — never one deadline
// for the whole connection, which would let the second write on a long-lived
// connection fail spuriously (or the first one block forever).
func (s *Server) handleConn(conn *net.UnixConn) {
	defer conn.Close()
	pc, err := s.peer(conn)
	if err != nil {
		return
	}
	r := bufio.NewReaderSize(conn, 64<<10)
	w := bufio.NewWriter(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		line, err := readLine(r, s.cfg.MaxRequestBytes)
		if errors.Is(err, io.EOF) {
			return
		}
		if errors.Is(err, io.ErrShortBuffer) {
			_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
			_ = writeResponse(w, errResponse("request exceeds %d bytes", s.cfg.MaxRequestBytes))
			return
		}
		if err != nil {
			return
		}
		req, derr := decodeRequest(line)
		var resp Response
		if derr != nil {
			resp = errResponse("%v", derr)
		} else if req.Method == MethodSubmitStream {
			if !s.authorizePeer(pc, req.Method) {
				_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
				_ = writeResponse(w, errResponse("permission denied"))
				return
			}
			s.submitStreamConn(pc, req, conn, w)
			return
		} else if req.Method == MethodWatch {
			if !s.authorizePeer(pc, req.Method) {
				_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
				_ = writeResponse(w, errResponse("permission denied"))
				return
			}
			s.watchConn(conn, w)
			return
		} else {
			resp = s.safeHandle(pc, req)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		if err := writeResponse(w, resp); err != nil {
			return
		}
		if derr != nil {
			// A malformed frame ends the session; do not try to resync.
			return
		}
	}
}

type queuedFrame struct {
	response Response
	ack      chan error
}

type connOutputSink struct {
	conn    *net.UnixConn
	writer  *bufio.Writer
	queue   chan queuedFrame
	initial chan queuedFrame
	done    chan struct{}
	once    sync.Once
	// writeTimeout bounds every single frame write (reset per write, so a
	// stalled reader fails the sink instead of pinning the handler).
	writeTimeout time.Duration
}

func newConnOutputSink(conn *net.UnixConn, writer *bufio.Writer, writeTimeout time.Duration) *connOutputSink {
	s := &connOutputSink{conn: conn, writer: writer, queue: make(chan queuedFrame, 32), initial: make(chan queuedFrame, 1), done: make(chan struct{}), writeTimeout: writeTimeout}
	go s.run()
	return s
}

func (s *connOutputSink) run() {
	defer s.once.Do(func() { close(s.done) })
	var first queuedFrame
	select {
	case <-s.done:
		return
	case first = <-s.initial:
	}
	if !s.send(first) {
		return
	}
	for {
		select {
		case <-s.done:
			return
		case frame := <-s.queue:
			if !s.send(frame) {
				return
			}
		}
	}
}

func (s *connOutputSink) send(frame queuedFrame) bool {
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	err := writeResponse(s.writer, frame.response)
	if frame.ack != nil {
		frame.ack <- err
	}
	return err == nil
}

func (s *connOutputSink) writeInitial(resp Response) error {
	frame := queuedFrame{response: resp, ack: make(chan error, 1)}
	select {
	case <-s.done:
		return io.ErrClosedPipe
	case s.initial <- frame:
	}
	select {
	case err := <-frame.ack:
		return err
	case <-s.done:
		return io.ErrClosedPipe
	}
}

func (s *connOutputSink) stop() { s.once.Do(func() { close(s.done) }) }

func (s *connOutputSink) WriteOutput(stream string, chunk []byte) error {
	frame := queuedFrame{response: Response{Frame: "chunk", Stream: stream, Data: base64.StdEncoding.EncodeToString(chunk), OK: true}}
	select {
	case <-s.done:
		return io.ErrClosedPipe
	case s.queue <- frame:
		return nil
	default:
		s.once.Do(func() { close(s.done) })
		return io.ErrShortWrite
	}
}

func (s *connOutputSink) write(resp Response) error {
	frame := queuedFrame{response: resp, ack: make(chan error, 1)}
	select {
	case <-s.done:
		return io.ErrClosedPipe
	case s.queue <- frame:
	}
	select {
	case err := <-frame.ack:
		return err
	case <-s.done:
		return io.ErrClosedPipe
	}
}

func (s *Server) submitStreamConn(pc PeerCred, req Request, conn *net.UnixConn, w *bufio.Writer) {
	sink := newConnOutputSink(conn, w, s.cfg.WriteTimeout)
	resp := s.handleSubmitWithSink(pc, req, sink)
	if !resp.OK {
		_ = sink.writeInitial(resp)
		sink.stop()
		return
	}
	id, _ := hex.DecodeString(resp.ID)
	defer sink.stop()
	defer s.store.detachStreamSink(id)
	if err := sink.writeInitial(resp); err != nil {
		return
	}
	// A vanished client must release this handler promptly (TSA-06): drain
	// whatever the socket yields, and treat EOF or any error as "peer gone".
	// The per-request read deadline is cleared first: a streaming client is
	// silent while it receives output, and an idle timeout must not be
	// mistaken for a departed peer.
	_ = conn.SetReadDeadline(time.Time{})
	peerGone := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(peerGone)
				return
			}
		}
	}()
	for {
		snap, ok := s.store.Result(id, 0)
		if !ok {
			_ = sink.write(errResponse("no such approval"))
			return
		}
		if streamHasResult(snap) {
			_ = sink.write(streamTerminalFrame(resp.ID, snap))
			return
		}
		done, ok := s.store.WaitDone(id)
		if !ok {
			_ = sink.write(errResponse("no such approval"))
			return
		}
		// Wait for the record to finish, for the client to go away, or for
		// shutdown.  A departed client leaves the command running and its
		// result in the audit log.
		select {
		case <-peerGone:
			return
		case <-done:
		case <-s.closed:
			// Shutdown must not hang on a stream whose outcome is still
			// open, but a result that already completed is delivered
			// rather than dropped.
			if final, ok := s.store.Result(id, 0); ok && streamHasResult(final) {
				_ = sink.write(streamTerminalFrame(resp.ID, final))
			}
			return
		}
	}
}

// streamHasResult reports whether a snapshot ends a streaming connection:
// a decision that finishes the record without execution (denied, expired),
// or a consumed record whose execution outcome has been recorded.  Consumed
// alone is not terminal — the command result may still be pending, and a
// terminal frame is the client's last frame on this connection.
func streamHasResult(snap Snapshot) bool {
	if snap.Status == core.Denied || snap.Status == core.Expired {
		return true
	}
	return snap.Status == core.Consumed && snap.ExitCode != nil
}

func streamTerminalFrame(idHex string, snap Snapshot) Response {
	return Response{Frame: "terminal", OK: true, ID: idHex, Status: snap.Status.String(), ExitCode: snap.ExitCode, Truncated: snap.Truncated, TimedOut: snap.TimedOut, Error: snap.RunError}
}

func writeResponse(w *bufio.Writer, resp Response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	return w.Flush()
}

// watchConn streams change notifications until the client disconnects.
// Subscriptions are bounded (MaxWatchers): at capacity the client gets an
// error frame instead of an unbounded registration.
func (s *Server) watchConn(conn *net.UnixConn, w *bufio.Writer) {
	changes, unsubscribe, ok := s.store.SubscribeChanges()
	if !ok {
		_ = writeResponse(w, errResponse("too many watch subscriptions (limit %d)", s.cfg.MaxWatchers))
		return
	}
	defer unsubscribe()
	// Detect a vanished client (TSA-06): this loop only writes, so without
	// a reader a closed connection would keep its subscription — and its
	// and its server slot — until the next heartbeat. The reader exits on
	// EOF, which closes peerGone and unwinds the subscription immediately.
	// Its read deadline is cleared first: a healthy watcher is silent, and
	// the idle deadline for request lines must not drop it.
	_ = conn.SetReadDeadline(time.Time{})
	peerGone := make(chan struct{})
	go func() {
		defer close(peerGone)
		buf := make([]byte, 512)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
	write := func(changed bool) bool {
		// Reset the write deadline on every write: a stalled reader fails
		// this connection instead of pinning it, and a healthy long-lived
		// watch is never killed by an old deadline.
		_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		return writeResponse(w, Response{OK: true, Changed: changed}) == nil
	}
	// Catch up immediately after every subscribe or reconnect. Consumers fetch
	// current state; the socket never carries command or approval details.
	if !write(true) {
		return
	}
	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-peerGone:
			return
		case <-changes:
			if !write(true) {
				return
			}
		case <-heartbeat.C:
			if !write(false) {
				return
			}
		}
	}
}

func (s *Server) safeHandle(pc PeerCred, req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "tsapproved: panic in handler: %v\n", r)
			resp = errResponse("internal error")
		}
	}()
	return s.handle(pc, req)
}

// authorizePeer applies the socket's credential gates (SPEC.md §6, §7).  The
// uid/gid come from the kernel, never from the request. Three classes, kept
// deliberately distinct:
//
//   - requester methods (ping, submit, submit_stream, result) are open to
//     every peer that reached the socket; a requester's authority over its
//     own records is enforced per-record in handleResult (pc.UID), not here;
//
//   - UI methods (pending, approve_begin, approve, deny, bootstrap_claim,
//     bootstrap_finish, cred_list, watch) are gated on the EXACT kernel uid
//     the config names (daemon.ui_uid) — the one account provisioned to run
//     the tailnet UI. Group membership (socket or approver gid) never grants
//     them. Root is preserved so the local CLI (audit, setup) keeps working.
//
//   - management methods (enroll_begin, enroll_finish, bootstrap_begin) are
//     root-only and console-only (SPEC.md §4): even the configured UI uid
//     must not enroll credentials or open the bootstrap window. The console
//     part is enforced by only exposing this over the local socket;
//     bootstrap_begin additionally requires an empty, unsealed registry.
func (s *Server) authorizePeer(pc PeerCred, method string) bool {
	root := pc.UID == 0
	switch method {
	case MethodPing, MethodSubmit, MethodSubmitStream, MethodResult:
		return true
	case MethodPending, MethodApproveBegin, MethodApprove, MethodDeny,
		MethodBootstrapClaim, MethodBootstrapFin, MethodCredList, MethodWatch:
		return root || (s.cfg.UIUID != 0 && pc.UID == s.cfg.UIUID)
	case MethodEnrollBegin, MethodEnrollFinish,
		MethodBootstrapBegin, MethodCredRevoke:
		return root
	}
	return false
}

func (s *Server) handle(pc PeerCred, req Request) Response {
	if req.Method == "" {
		return errResponse("method is required")
	}
	if !s.authorizePeer(pc, req.Method) {
		return errResponse("permission denied")
	}
	switch req.Method {
	case MethodPing:
		return Response{OK: true}
	case MethodSubmit:
		return s.handleSubmit(pc, req)
	case MethodResult:
		return s.handleResult(pc, req)
	case MethodPending:
		return s.handlePending()
	case MethodApproveBegin:
		return s.handleApproveBegin(req)
	case MethodApprove:
		return s.handleApprove(req)
	case MethodDeny:
		return s.handleDeny(req)
	case MethodEnrollBegin:
		return s.handleEnrollBegin(req)
	case MethodEnrollFinish:
		return s.handleEnrollFinish(req)
	case MethodCredList:
		return Response{OK: true, Credentials: s.store.ListCredentials()}
	case MethodCredRevoke:
		if id, err := hex.DecodeString(req.ID); err != nil || len(id) == 0 || len(id) > 1024 {
			return errResponse("credential id is malformed")
		}
		if err := s.store.RevokeCredential(req.ID); err != nil {
			return errResponse("%v", err)
		}
		s.enrollMu.Lock()
		s.enrollments = map[string]*enrollSession{}
		s.bootstrap = nil
		s.enrollMu.Unlock()
		return Response{OK: true, CredID: req.ID, Status: "revoked"}
	case MethodBootstrapBegin:
		return s.handleBootstrapBegin()
	case MethodBootstrapClaim:
		return s.handleBootstrapClaim(req)
	case MethodBootstrapFin:
		return s.handleBootstrapFinish(req)
	default:
		return errResponse("unknown method %q", req.Method)
	}
}

func (s *Server) handleSubmit(pc PeerCred, req Request) Response {
	return s.handleSubmitWithSink(pc, req, nil)
}

func (s *Server) handleSubmitWithSink(pc PeerCred, req Request, sink OutputSink) Response {
	argv, err := argvBytes(req.Argv)
	if err != nil {
		return errResponse("%v", err)
	}
	if err := validateCwd(req.Cwd); err != nil {
		return errResponse("%v", err)
	}
	if err := requireNonblankReason(req.Reason); err != nil {
		return errResponse("%v", err)
	}
	if err := validateReason(req.Reason); err != nil {
		return errResponse("%v", err)
	}
	snap, err := s.store.SubmitStreaming(argv, req.Cwd, req.Reason, pc.UID, sink)
	if err != nil {
		return errResponse("%v", err)
	}
	return Response{
		OK: true, ID: hex.EncodeToString(snap.ID),
		StatementHash: hex.EncodeToString(snap.Challenge),
		ExpiresAt:     snap.ExpiresAt,
		Statement:     base64.StdEncoding.EncodeToString(snap.Statement),
		Challenge:     hex.EncodeToString(snap.Challenge),
		Rendered:      snap.Rendered,
	}
}

func (s *Server) handleResult(pc PeerCred, req Request) Response {
	id, err := parseHexID(req.ID, 16)
	if err != nil {
		return errResponse("%v", err)
	}
	snap, ok := s.store.Result(id, 0)
	if !ok {
		return errResponse("no such approval")
	}
	if pc.UID != 0 && snap.RequesterUID != pc.UID {
		return errResponse("permission denied")
	}
	wait := 30 * time.Second
	if req.WaitMS != 0 {
		if req.WaitMS < 0 || req.WaitMS > MaxWaitMillis {
			return errResponse("wait_ms must be between 1 and %d", MaxWaitMillis)
		}
		wait = time.Duration(req.WaitMS) * time.Millisecond
	}
	snap, _ = s.store.Result(id, wait)
	resp := Response{OK: true, ID: req.ID, Status: snap.Status.String(), Truncated: snap.Truncated, TimedOut: snap.TimedOut}
	if snap.ExitCode != nil {
		resp.ExitCode = snap.ExitCode
	}
	resp.Stdout = base64.StdEncoding.EncodeToString(snap.Stdout)
	resp.Stderr = base64.StdEncoding.EncodeToString(snap.Stderr)
	return resp
}

func (s *Server) handlePending() Response {
	snaps := s.store.PendingList()
	out := make([]PendingInfo, 0, len(snaps))
	for _, p := range snaps {
		info := PendingInfo{
			ID: hex.EncodeToString(p.ID), Statement: base64.StdEncoding.EncodeToString(p.Statement),
			Challenge: hex.EncodeToString(p.Challenge), Rendered: p.Rendered,
			ExpiresAt: p.ExpiresAt, RequesterUID: p.RequesterUID, Status: p.Status.String(),
			CreatedAt: p.CreatedAt, ExitCode: p.ExitCode,
		}
		if p.Exec.ResolvedPath != "" {
			info.Executable = &ExecutableInfo{
				RequestedPath:    p.Exec.RequestedPath,
				ResolvedPath:     p.Exec.ResolvedPath,
				UID:              p.Exec.UID,
				GID:              p.Exec.GID,
				Mode:             p.Exec.Mode,
				RootOnlyWritable: p.Exec.RootOnlyWritable,
				Warning:          p.Exec.Warning(),
			}
		}
		if display, ok := core.DecodeDisplayData(p.Statement); ok {
			info.IssuedAt = display.IssuedAt
			info.ExpiresAt = display.ExpiresAt
			info.RequesterUID = display.RequesterUID
			info.Argv = display.Argv
			info.Cwd = display.Cwd
			info.Reason = display.Reason
			info.Env = make([]DisplayEnv, len(display.Env))
			for i, kv := range display.Env {
				info.Env[i] = DisplayEnv{Name: kv[0], Value: kv[1]}
			}
		}
		out = append(out, info)
	}
	return Response{OK: true, Pending: out}
}

// checkPolicyIdentity is the explicit-policy allowlist check: the verified
// decision restricted to what the socket knows about an acting identity (its
// login name). The peer's tags and stable device IDs are tailnet facts the
// daemon never sees, so only the identity list can match here.
func (s *Server) checkPolicyIdentity(identity string) error {
	if ok, why := core.Authorize(core.Peer{LoginName: identity, Role: s.cfg.Policy.RequiredRole}, s.cfg.Policy); !ok {
		return fmt.Errorf("identity is not admitted: %s", why)
	}
	return nil
}

// checkApprover gates the acting identity on the approve/deny paths.  Two
// durable authorities can admit it:
//
//  1. the sealed credential registry — an identity with an enrolled passkey
//     is an approver by enrollment.  This is the durable enrollment-based
//     narrowing: the bootstrap window exists to create exactly this kind of
//     approver, and a no-identity fresh setup (empty policy.identities) has
//     no other allowlist.  The registry only ever grows through root-run
//     enrollment or the one-shot bootstrap, so it cannot be self-serve.
//  2. the explicit policy, preserved verbatim — deployments that manage
//     admission in the config keep working unchanged.
//
// Approval afterwards still requires an actual verified passkey assertion
// (BeginLogin/FinishLogin, user verification required); this gate only
// decides who may start the ceremony.
func (s *Server) checkApprover(identity, device string) error {
	if err := s.checkPolicyIdentity(identity); err != nil {
		return err
	}
	for _, c := range s.store.ListCredentials() {
		if c.BoundIdentity == identity && c.BoundDevice == device {
			if s.trace != nil {
				s.trace.Event("authorize", map[string]any{"identity": identity, "source": "credential"})
			}
			return nil
		}
	}
	return errors.New("no enrolled credential for this identity and device")
}

// policyConfigured reports whether the config carries an explicit principal
// allowlist (identity, tag or device entries).
func policyConfigured(p core.Policy) bool {
	return len(p.Identities) > 0 || len(p.Tags) > 0 || len(p.Devices) > 0
}

// checkBootstrapIdentity gates the claiming identity of the one-shot
// bootstrap window.  With an explicit policy configured, the previous
// behaviour is preserved verbatim: only an identity the policy admits may
// claim.  With NO principals configured — the no-identity fresh setup — any
// well-formed identity may claim: the window is capability-gated instead
// (the tailnet capability checked at the UI's admission layer, plus the
// root-held one-time key, the single claim and the durable seal), and the
// entire point of the window is to enroll an identity no list contains yet.
func (s *Server) checkBootstrapIdentity(identity string) error {
	if policyConfigured(s.cfg.Policy) {
		return s.checkPolicyIdentity(identity)
	}
	return nil
}

func (s *Server) handleApproveBegin(req Request) Response {
	id, err := parseHexID(req.ID, 16)
	if err != nil {
		return errResponse("%v", err)
	}
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := s.checkApprover(req.Identity, req.Device); err != nil {
		return errResponse("%v", err)
	}
	snap, ok := s.store.Result(id, 0)
	if !ok {
		return errResponse("no such approval")
	}
	if snap.Status != core.Pending {
		return errResponse("approval is %s", snap.Status)
	}
	opts, _, err := s.wa.BeginLogin(req.Identity, snap.Challenge)
	if err != nil {
		return errResponse("%v", err)
	}
	raw, err := json.Marshal(opts)
	if err != nil {
		return errResponse("internal error")
	}
	return Response{OK: true, ID: req.ID, PublicKey: raw, ExpiresAt: snap.ExpiresAt}
}

func (s *Server) handleApprove(req Request) Response {
	id, err := parseHexID(req.ID, 16)
	if err != nil {
		return errResponse("%v", err)
	}
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := validateBlob("assertion", req.Assertion); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := s.checkApprover(req.Identity, req.Device); err != nil {
		return errResponse("%v", err)
	}
	snap, ok := s.store.Result(id, 0)
	if !ok {
		return errResponse("no such approval")
	}
	if snap.Status != core.Pending {
		return errResponse("approval is %s", snap.Status)
	}
	// TSA-11: one critical section per credential spans the verification, the
	// clone-counter update and the consume, so two assertions for the same
	// passkey can never interleave (a stale read could otherwise let a lower
	// counter overwrite a higher one, or let a clone signal go unrecorded).
	// The lock is keyed on the credential the assertion claims; a claim that
	// validation rejects releases it without touching state.
	claimed, err := AssertionCredentialID([]byte(req.Assertion))
	if err != nil {
		return errResponse("assertion rejected: %v", err)
	}
	unlock := s.wa.LockCredential(claimed)
	defer unlock()
	cred, sc, err := s.wa.FinishLogin(req.Identity, snap.Challenge, bytes.NewReader([]byte(req.Assertion)))
	if err != nil {
		return errResponse("assertion rejected: %v", err)
	}
	// go-webauthn resolves the claimed id against the enrolled registry, so
	// these are the same credential; the check pins that invariant to the
	// lock key rather than to the library's current implementation.
	if !bytes.Equal(claimed, cred.ID) {
		return errResponse("assertion rejected: credential id mismatch")
	}
	if s.trace != nil {
		s.trace.Event("verified", map[string]any{"id": req.ID, "cred": hex.EncodeToString(cred.ID), "identity": req.Identity, "device": req.Device, "challenge": hex.EncodeToString(snap.Challenge)})
	}
	// Bound concurrent executions (TSA-06): the capacity is taken before
	// the record is consumed, so an approval is never accepted and then
	// dropped for lack of a slot. A full capacity rejects outright — no
	// queue, nothing that could block shutdown.
	select {
	case s.execSem <- struct{}{}:
	default:
		return errResponse("concurrent execution limit reached (%d commands running); retry once one finishes", s.cfg.MaxConcurrentExec)
	}
	_, verdict, err := s.store.Approve(id, req.Identity, req.Device, cred.ID, []byte(req.Assertion), &sc)
	if err != nil {
		<-s.execSem
		return errResponse("%v", err)
	}
	if !verdict.Execute {
		<-s.execSem
		return Response{OK: false, Error: "approval rejected", Reason: verdict.Reason}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		// Release the slot exactly once on every exit path, and survive a
		// panicking command instead of taking the daemon down with it.
		defer func() {
			<-s.execSem
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "tsapproved: panic executing approval: %v\n", r)
			}
		}()
		s.execute(id)
	}()
	return Response{OK: true, ID: req.ID, Status: core.Consumed.String()}
}

type outputStreamWriter struct {
	sink   OutputSink
	stream string
}

func (w outputStreamWriter) Write(p []byte) (int, error) {
	if err := w.sink.WriteOutput(w.stream, append([]byte(nil), p...)); err != nil {
		return len(p), nil
	}
	return len(p), nil
}

// execute runs an already-consumed approval and records the outcome.  The
// record was consumed under the store lock before this goroutine existed, so
// it can run at most once.
func (s *Server) execute(id []byte) {
	snap, ok := s.store.Result(id, 0)
	if !ok {
		return
	}
	if !s.store.DispatchAllowed(id) {
		if err := s.store.RecordExecution(id, ExecResult{ExitCode: -1}, errors.New("approval expired before command dispatch")); err != nil {
			fmt.Fprintf(os.Stderr, "tsapproved: record expired dispatch %x: %v\n", id, err)
		}
		return
	}
	// TSA-02: the operator approved the executable file that was captured at
	// submission; if it is no longer that file (swapped inode, retargeted
	// symlink, edited content) refuse to run it and record the refusal.
	if err := s.store.VerifyExecutable(id); err != nil {
		if rerr := s.store.RecordExecution(id, ExecResult{ExitCode: -1}, err); rerr != nil {
			fmt.Fprintf(os.Stderr, "tsapproved: record refused execution %x: %v\n", id, rerr)
		}
		return
	}
	var res ExecResult
	var err error
	if runner, ok := s.store.runner.(interface {
		RunStreaming([][]byte, string, [][2]string, time.Duration, int, io.Writer, io.Writer) (ExecResult, error)
	}); ok {
		sink := s.store.streamSink(id)
		if sink != nil {
			res, err = runner.RunStreaming(snap.Argv, snap.Cwd, snap.Env, s.cfg.ExecTimeout, s.cfg.MaxOutputBytes, outputStreamWriter{sink, "stdout"}, outputStreamWriter{sink, "stderr"})
		} else {
			res, err = s.store.runner.Run(snap.Argv, snap.Cwd, snap.Env, s.cfg.ExecTimeout, s.cfg.MaxOutputBytes)
		}
	} else {
		res, err = s.store.runner.Run(snap.Argv, snap.Cwd, snap.Env, s.cfg.ExecTimeout, s.cfg.MaxOutputBytes)
	}
	if rerr := s.store.RecordExecution(id, res, err); rerr != nil {
		fmt.Fprintf(os.Stderr, "tsapproved: record execution %x: %v\n", id, rerr)
	}
}

func (s *Server) handleDeny(req Request) Response {
	id, err := parseHexID(req.ID, 16)
	if err != nil {
		return errResponse("%v", err)
	}
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := s.checkApprover(req.Identity, req.Device); err != nil {
		return errResponse("%v", err)
	}
	if _, err := s.store.Deny(id, req.Identity, req.Device); err != nil {
		return errResponse("%v", err)
	}
	return Response{OK: true, ID: req.ID, Status: core.Denied.String()}
}

// enrollTokenBytes is the entropy of an enrollment token; its hex encoding
// is what the operator's browser holds and what enroll_finish must present.
const enrollTokenBytes = 32

// enrollWindow is the lifetime of an enrollment session (TSA-15): short on
// purpose. A enrollment URL is generated by the root operator and completed
// on the approver's device within minutes; a long-lived session is a
// standing invitation. Not configurable, like bootstrapWindow.
const enrollWindow = 5 * time.Minute

// enrollTokenShapeErr is the error for a token that is not 64 hex chars. It
// is returned BEFORE the session map is touched, so a malformed guess can
// neither burn the live window nor probe it.
func enrollTokenShapeErr() Response {
	return errResponse("enrollment token is malformed")
}

func (s *Server) handleEnrollBegin(req Request) Response {
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateLabel(req.Label); err != nil {
		return errResponse("%v", err)
	}
	token := make([]byte, enrollTokenBytes)
	if _, err := rand.Read(token); err != nil {
		return errResponse("internal error")
	}
	opts, session, err := s.wa.BeginRegistration(req.Identity)
	if err != nil {
		return errResponse("%v", err)
	}
	tok := hex.EncodeToString(token)
	// Token at rest (TSA-15): only the SHA-256 of the token keys the
	// session, exactly like the bootstrap window's key. A memory read,
	// trace or core dump cannot recover a usable enrollment URL.
	sum := sha256.Sum256(token)
	key := hex.EncodeToString(sum[:])
	expires := s.clock().Add(enrollWindow)
	s.enrollMu.Lock()
	// One live enrollment window at a time; a new one revokes the old.
	s.enrollments = map[string]*enrollSession{
		key: {identity: req.Identity, label: req.Label, session: session, expires: expires},
	}
	s.enrollMu.Unlock()
	raw, err := json.Marshal(opts)
	if err != nil {
		return errResponse("internal error")
	}
	if s.trace != nil {
		s.trace.Event("enroll_begin", map[string]any{"identity": req.Identity, "expires": expires.Unix()})
	}
	// No audit append here, deliberately: the window opening is
	// trace-logged above, and AddCredential writes the durable
	// "enrolled" audit entry at finish. (An extra fsync'd append at
	// begin measurably perturbed exec-slot timing in the concurrent
	// approval tests; the trace is the right record for an uncompleted
	// window, and neither record carries the token or the URL.)
	return Response{
		OK: true, PublicKey: raw, Token: tok, ExpiresAt: expires.Unix(),
		// Fragment, not query (TSA-15): a ?token= URL leaks into server
		// logs, Referer headers and browser history. The fragment never
		// reaches the wire on the enroll page's requests.
		URL: s.cfg.Origin + "/enroll#" + tok,
	}
}

func (s *Server) handleEnrollFinish(req Request) Response {
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := validateLabel(req.Label); err != nil {
		return errResponse("%v", err)
	}
	if err := validateBlob("credential", req.Credential); err != nil {
		return errResponse("%v", err)
	}
	// Token shape first (TSA-15): anything that is not the exact 64-hex-char
	// encoding of a 32-byte token is rejected before the session map is
	// touched, so malformed guesses neither burn the live window nor
	// distinguish a live session from a dead one.
	if len(req.Token) != 2*enrollTokenBytes {
		return enrollTokenShapeErr()
	}
	rawTok, err := hex.DecodeString(req.Token)
	if err != nil {
		return enrollTokenShapeErr()
	}
	sum := sha256.Sum256(rawTok)
	tokKey := hex.EncodeToString(sum[:])
	// Consume the token before verifying: a failed ceremony burns the window
	// (single use, TSA-15) — a replayed or half-completed attempt can never
	// finish the same session twice.
	s.enrollMu.Lock()
	es, ok := s.enrollments[tokKey]
	delete(s.enrollments, tokKey)
	s.enrollMu.Unlock()
	if !ok {
		return errResponse("unknown or used enrollment token")
	}
	if s.clock().After(es.expires) {
		return errResponse("enrollment window expired")
	}
	// The completing principal must be the exact (identity, device) pair the
	// session finishes under: the identity was fixed at begin time; the
	// credential is bound to the device that completes it and never to
	// anything else (TSA-15).
	if es.identity != req.Identity {
		return errResponse("enrollment identity mismatch")
	}
	cred, err := s.wa.FinishRegistration(req.Identity, es.session, bytes.NewReader([]byte(req.Credential)))
	if err != nil {
		return errResponse("registration rejected: %v", err)
	}
	label := req.Label
	if label == "" {
		label = es.label
	}
	if err := s.store.AddCredential(Credential{
		ID: cred.ID, Key: *cred, BoundIdentity: req.Identity, BoundDevice: req.Device,
		Label: label, CreatedAt: s.clock(),
	}); err != nil {
		return errResponse("%v", err)
	}
	if s.trace != nil {
		s.trace.Event("enroll_finish", map[string]any{"identity": req.Identity, "cred": hex.EncodeToString(cred.ID)})
	}
	return Response{OK: true, CredID: hex.EncodeToString(cred.ID)}
}

// ---------------------------------------------------------------- bootstrap
//
// The first-approver flow (SPEC.md §4.1): a root operator over SSH asks the
// daemon for a one-shot URL; the URL's #key= fragment is carried to an
// admitted phone browser, which erases it immediately, claims the window,
// and runs the WebAuthn registration.  The credential is bound to the
// claiming connection's (identity, device) pair, the registry is sealed
// durably, and the window can never be re-opened afterwards.

// handleBootstrapBegin opens the window.  Root-only over the local socket
// (checked by authorizePeer); refused while any credential exists or the
// seal file is present.  The key exists only in this response, which only
// the invoking CLI's stdout sees — it is never audited, traced or logged.
func (s *Server) handleBootstrapBegin() Response {
	if ok, why := s.store.BootstrapAvailable(); !ok {
		return errResponse("bootstrap unavailable: %s", why)
	}
	key := make([]byte, bootstrapKeySize)
	if _, err := rand.Read(key); err != nil {
		return errResponse("internal error")
	}
	expires := s.clock().Add(bootstrapWindow)
	s.enrollMu.Lock()
	// One live window at a time; a new one revokes the old.
	s.bootstrap = &bootstrapSession{
		keyHash: sha256.Sum256(key),
		expires: expires,
	}
	s.enrollMu.Unlock()
	if s.trace != nil {
		s.trace.Event("bootstrap_begin", map[string]any{"expires": expires.Unix()})
	}
	s.auditBootstrap("opened", expires)
	return Response{
		OK:        true,
		URL:       s.cfg.Origin + "/bootstrap#key=" + base64.RawURLEncoding.EncodeToString(key),
		ExpiresAt: expires.Unix(),
	}
}

// auditBootstrap writes an audit entry for the bootstrap window that carries
// no secret: no key, no URL.
func (s *Server) auditBootstrap(decision string, expires time.Time) {
	_ = s.store.Audit(AuditEntry{
		Event: "bootstrap", Decision: decision,
		Reason: fmt.Sprintf("bootstrap window %s; expires %s", decision, expires.UTC().Format(time.RFC3339)),
	})
}

// parseBootstrapKey decodes the base64url key from the URL fragment.
func parseBootstrapKey(key string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		return nil, errors.New("key is malformed")
	}
	if len(raw) != bootstrapKeySize {
		return nil, errors.New("key is malformed")
	}
	return raw, nil
}

// handleBootstrapClaim is called by the UI on behalf of the admitted browser
// connection: it proves knowledge of the key, locks the window to this
// connection's (identity, device) pair, and returns the WebAuthn creation
// options for the passkey setup.  The identity gate is capability-shaped
// (checkBootstrapIdentity): the claiming peer's authority comes from the
// tailnet capability the UI already verified plus the root-held one-time
// key — never from enrollment (the claimer is enrolling) and, in a
// no-identity fresh setup, not from an allowlist either, because none is
// configured.
func (s *Server) handleBootstrapClaim(req Request) Response {
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := s.checkBootstrapIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	raw, err := parseBootstrapKey(req.Key)
	if err != nil {
		return errResponse("%v", err)
	}
	sum := sha256.Sum256(raw)

	s.enrollMu.Lock()
	bs := s.bootstrap
	if bs == nil || bs.keyHash != sum {
		s.enrollMu.Unlock()
		return errResponse("unknown or expired bootstrap key")
	}
	if s.clock().After(bs.expires) {
		s.bootstrap = nil
		s.enrollMu.Unlock()
		return errResponse("bootstrap window expired")
	}
	if bs.claimed {
		s.enrollMu.Unlock()
		return errResponse("bootstrap window was already claimed")
	}
	opts, session, err := s.wa.BeginRegistration(req.Identity)
	if err != nil {
		s.bootstrap = nil
		s.enrollMu.Unlock()
		return errResponse("%v", err)
	}
	// One claim per window: from here the registration is locked to this
	// connection's (identity, device) pair.
	bs.claimed = true
	bs.identity = req.Identity
	bs.device = req.Device
	bs.session = session
	s.enrollMu.Unlock()

	rawOpts, err := json.Marshal(opts)
	if err != nil {
		return errResponse("internal error")
	}
	if s.trace != nil {
		s.trace.Event("bootstrap_claim", map[string]any{"expires": bs.expires.Unix(), "identity": req.Identity, "device": req.Device, "claim_verified": true})
	}
	return Response{OK: true, PublicKey: rawOpts, ExpiresAt: bs.expires.Unix()}
}

// handleBootstrapFinish verifies the attestation and registers the first
// credential bound to the claiming connection's (identity, device) pair.
// The window is consumed before verification — a failed ceremony burns it —
// and the durable seal is written by the store under one lock, so concurrent
// finishes cannot both register.
func (s *Server) handleBootstrapFinish(req Request) Response {
	if err := validateIdentity(req.Identity); err != nil {
		return errResponse("%v", err)
	}
	if err := validateDevice(req.Device); err != nil {
		return errResponse("%v", err)
	}
	if err := validateBlob("credential", req.Credential); err != nil {
		return errResponse("%v", err)
	}
	raw, err := parseBootstrapKey(req.Key)
	if err != nil {
		return errResponse("%v", err)
	}
	sum := sha256.Sum256(raw)

	s.enrollMu.Lock()
	bs := s.bootstrap
	if bs == nil || bs.keyHash != sum {
		s.enrollMu.Unlock()
		return errResponse("unknown or expired bootstrap key")
	}
	if s.clock().After(bs.expires) {
		s.bootstrap = nil
		s.enrollMu.Unlock()
		return errResponse("bootstrap window expired")
	}
	if !bs.claimed || bs.identity != req.Identity || bs.device != req.Device {
		s.enrollMu.Unlock()
		return errResponse("bootstrap window is not claimed by this identity and device")
	}
	// Consume before verifying: a failed ceremony burns the window.
	session := bs.session
	s.bootstrap = nil
	s.enrollMu.Unlock()

	cred, err := s.wa.FinishRegistration(req.Identity, session, bytes.NewReader([]byte(req.Credential)))
	if err != nil {
		return errResponse("registration rejected: %v", err)
	}
	if err := s.store.BootstrapComplete(Credential{
		ID: cred.ID, Key: *cred,
		BoundIdentity: req.Identity, BoundDevice: req.Device,
		Label: "bootstrap first approver", CreatedAt: s.clock(),
	}); err != nil {
		return errResponse("%v", err)
	}
	return Response{OK: true, CredID: hex.EncodeToString(cred.ID)}
}
