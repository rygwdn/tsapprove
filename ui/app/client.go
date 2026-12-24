package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"tsapprove/protocol"
)

// Client is the UI's view of the daemon: a thin caller of the unix-socket API
// (SPEC.md §6). It sends protocol.Request (the daemon's own wire type) and
// reads exactly one newline-terminated protocol.Response per call. The UI adds
// nothing to the protocol and decides nothing: every state change is the
// daemon's.
type Client struct {
	SocketPath string
	// DialTimeout bounds the connect; ReadTimeout bounds the daemon's reply.
	DialTimeout time.Duration
	ReadTimeout time.Duration
}

func NewClient(socketPath string) *Client {
	return &Client{SocketPath: socketPath, DialTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second}
}

// call dials, sends one request, and reads one response line. One connection
// per call: no sessions, no cookies, nothing to clean up.
func (c *Client) call(req protocol.Request) (protocol.Response, error) {
	var resp protocol.Response
	if req.Method == "" {
		return resp, errors.New("internal: method is required")
	}
	d := net.Dialer{Timeout: c.dialTimeout()}
	conn, err := d.Dial("unix", c.SocketPath)
	if err != nil {
		return resp, fmt.Errorf("daemon socket: %w", err)
	}
	defer conn.Close()

	line, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	_ = conn.SetDeadline(time.Now().Add(c.readTimeout()))
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return resp, fmt.Errorf("daemon write: %w", err)
	}
	r := bufio.NewReaderSize(conn, 1<<20)
	respLine, err := r.ReadString('\n')
	if err != nil {
		return resp, fmt.Errorf("daemon read: %w", err)
	}
	if err := json.Unmarshal([]byte(respLine), &resp); err != nil {
		return resp, fmt.Errorf("daemon reply is not protocol JSON: %w", err)
	}
	return resp, nil
}

func (c *Client) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 5 * time.Second
}

func (c *Client) readTimeout() time.Duration {
	if c.ReadTimeout > 0 {
		return c.ReadTimeout
	}
	return 60 * time.Second
}

// Watch blocks on the authenticated local socket until a state invalidation,
// cancellation, or disconnect. The daemon also sends bounded heartbeats so the
// socket and intermediaries can detect a dead peer.
func (c *Client) Watch(ctx context.Context, onChange func()) error {
	d := net.Dialer{Timeout: c.dialTimeout()}
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return fmt.Errorf("daemon socket: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()

	line, err := json.Marshal(protocol.Request{Method: protocol.MethodWatch})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("daemon watch write: %w", err)
	}
	r := bufio.NewReaderSize(conn, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(c.readTimeout()))
		line, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("daemon watch read: %w", err)
		}
		var resp protocol.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			return fmt.Errorf("daemon watch reply is not protocol JSON: %w", err)
		}
		if !resp.OK {
			return errors.New(resp.Error)
		}
		if resp.Changed && onChange != nil {
			onChange()
		}
	}
}

// Pending lists the daemon's records. The UI renders only records whose
// status is "pending"; everything else (consumed, denied, expired) is closed
// and the page 404s.
func (c *Client) Pending() ([]protocol.PendingInfo, error) {
	resp, err := c.call(protocol.Request{Method: protocol.MethodPending})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp.Pending, nil
}

// FindPending returns the pending record with the given hex id, if it is
// still pending.
func (c *Client) FindPending(idHex string) (protocol.PendingInfo, error) {
	all, err := c.Pending()
	if err != nil {
		return protocol.PendingInfo{}, err
	}
	for _, p := range all {
		if p.ID == idHex && p.Status == "pending" {
			return p, nil
		}
	}
	return protocol.PendingInfo{}, ErrNotFound
}

// ApproveBegin asks the daemon for the WebAuthn assertion options for a
// pending record. The returned raw JSON is passed to the browser VERBATIM:
// the challenge inside it is the daemon's statement-derived challenge, and
// the UI neither re-derives, re-hashes, nor modifies it.
func (c *Client) ApproveBegin(idHex, identity, device string) (json.RawMessage, error) {
	resp, err := c.call(protocol.Request{Method: protocol.MethodApproveBegin, ID: idHex, Identity: identity, Device: device})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	if len(resp.PublicKey) == 0 {
		return nil, errors.New("daemon returned no assertion options")
	}
	return resp.PublicKey, nil
}

// Approve posts the browser's assertion to the daemon, which — not the UI —
// verifies the WebAuthn envelope and runs the verified decision.
func (c *Client) Approve(idHex, identity, device string, assertion []byte) (protocol.Response, error) {
	return c.call(protocol.Request{Method: protocol.MethodApprove, ID: idHex, Identity: identity, Device: device, Assertion: string(assertion)})
}

// Deny asks the daemon to deny a pending record.
func (c *Client) Deny(idHex, identity, device string) (protocol.Response, error) {
	return c.call(protocol.Request{Method: protocol.MethodDeny, ID: idHex, Identity: identity, Device: device})
}

// DaemonError is a refusal the daemon itself sent back (Response{OK:false}).
// Its message is written for the operator (e.g. "bootstrap window expired")
// and safe to relay to the admitted page so the reason is not hidden.
type DaemonError struct{ Msg string }

func (e *DaemonError) Error() string { return e.Msg }

// BootstrapClaim proves knowledge of the bootstrap URL key on behalf of the
// admitted browser connection and returns the WebAuthn registration options
// (raw JSON, forwarded to the browser verbatim).  The device is the stable
// node ID of the connection the page was served to.
func (c *Client) BootstrapClaim(key, identity, device string) (json.RawMessage, error) {
	resp, err := c.call(protocol.Request{Method: protocol.MethodBootstrapClaim, Key: key, Identity: identity, Device: device})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, &DaemonError{Msg: resp.Error}
	}
	if len(resp.PublicKey) == 0 {
		return nil, errors.New("daemon returned no registration options")
	}
	return resp.PublicKey, nil
}

// BootstrapFinish posts the browser's attestation to the daemon, which — not
// the UI — verifies it, binds the credential to the (identity, device) pair
// and seals the registry.
func (c *Client) BootstrapFinish(key, identity, device string, attestation []byte) (protocol.Response, error) {
	return c.call(protocol.Request{
		Method: protocol.MethodBootstrapFin, Key: key, Identity: identity,
		Device: device, Credential: string(attestation),
	})
}

// Credentials asks the daemon for its credential registry (cred_list).  It
// is the durable source of truth for enrollment: the UI derives its
// managed/fresh mode and the enrolled-identity set from it on every
// normal-route request and never keeps a copy of its own, so a restarted UI
// can never act on a stale enrollment view.  The daemon gates it to the same
// local socket/approver group that may already see pending records.
func (c *Client) Credentials() ([]protocol.CredentialInfo, error) {
	resp, err := c.call(protocol.Request{Method: protocol.MethodCredList})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp.Credentials, nil
}

// ErrNotFound marks "no such pending approval" so handlers can map it to 404.
var ErrNotFound = errors.New("no such pending approval")
