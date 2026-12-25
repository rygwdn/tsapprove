package daemon

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// Unix-socket protocol (SPEC.md §6), newline-delimited JSON, one object per
// line.  Decoding is strict: bounded line length, no unknown fields, no
// duplicate keys, no trailing tokens, and per-field bounds checked before any
// state is touched.

const (
	MethodSubmit         = "submit"
	MethodSubmitStream   = "submit_stream"
	MethodResult         = "result"
	MethodPending        = "pending"
	MethodApproveBegin   = "approve_begin"
	MethodApprove        = "approve"
	MethodDeny           = "deny"
	MethodEnrollBegin    = "enroll_begin"
	MethodEnrollFinish   = "enroll_finish"
	MethodCredList       = "cred_list"
	MethodCredRevoke     = "cred_revoke"
	MethodWatch          = "watch"
	MethodBootstrapBegin = "bootstrap_begin"
	MethodBootstrapClaim = "bootstrap_claim"
	MethodBootstrapFin   = "bootstrap_finish"
	MethodPing           = "ping"
)

// MaxKeyLen bounds the bootstrap URL key on the wire (base64url of 32 bytes
// is 43 characters).
const MaxKeyLen = 128

// Request field bounds.  Everything is checked before use (SPEC.md §4 step 1).
const (
	MaxArgv       = 64
	MaxArgLen     = 4096
	MaxArgvBytes  = 64 << 10
	MaxCwdLen     = 1024
	MaxReasonLen  = 4096
	MaxIdentity   = 256
	MaxBlobField  = 64 << 10
	MaxLabelLen   = 64
	MaxWaitMillis = 10 * 60 * 1000
)

type Request struct {
	Method     string   `json:"method"`
	ID         string   `json:"id,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Identity   string   `json:"identity,omitempty"`
	Device     string   `json:"device,omitempty"`
	Assertion  string   `json:"assertion,omitempty"`
	Credential string   `json:"credential,omitempty"`
	Token      string   `json:"token,omitempty"`
	Key        string   `json:"key,omitempty"`
	Label      string   `json:"label,omitempty"`
	WaitMS     int      `json:"wait_ms,omitempty"`
}

type Response struct {
	Frame         string           `json:"frame,omitempty"`
	Stream        string           `json:"stream,omitempty"`
	Data          string           `json:"data,omitempty"` // base64 live chunk
	OK            bool             `json:"ok"`
	Error         string           `json:"error,omitempty"`
	Reason        string           `json:"reason,omitempty"`
	ID            string           `json:"id,omitempty"`
	StatementHash string           `json:"statement_hash,omitempty"`
	ExpiresAt     int64            `json:"expires_at,omitempty"`
	Statement     string           `json:"statement,omitempty"` // base64
	Challenge     string           `json:"challenge,omitempty"` // hex
	Rendered      string           `json:"rendered,omitempty"`
	PublicKey     json.RawMessage  `json:"public_key,omitempty"`
	Token         string           `json:"token,omitempty"`
	URL           string           `json:"url,omitempty"`
	Pending       []PendingInfo    `json:"pending,omitempty"`
	Status        string           `json:"status,omitempty"`
	ExitCode      *int             `json:"exit_code,omitempty"`
	Stdout        string           `json:"stdout,omitempty"` // base64
	Stderr        string           `json:"stderr,omitempty"` // base64
	Truncated     bool             `json:"truncated,omitempty"`
	TimedOut      bool             `json:"timed_out,omitempty"`
	Changed       bool             `json:"changed,omitempty"`
	CredID        string           `json:"cred_id,omitempty"`
	Credentials   []CredentialInfo `json:"credentials,omitempty"`
}

type CredentialInfo struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	BoundIdentity string `json:"bound_identity"`
	BoundDevice   string `json:"bound_device"`
	CreatedAt     string `json:"created_at"`
}

type PendingInfo struct {
	ID           string       `json:"id"`
	Statement    string       `json:"statement"`
	Challenge    string       `json:"challenge"`
	Rendered     string       `json:"rendered"`
	IssuedAt     int64        `json:"issued_at,omitempty"`
	ExpiresAt    int64        `json:"expires_at"`
	RequesterUID uint32       `json:"requester_uid"`
	Argv         []string     `json:"argv,omitempty"`
	Cwd          string       `json:"cwd,omitempty"`
	Env          []DisplayEnv `json:"env,omitempty"`
	Reason       string       `json:"reason,omitempty"`
	Status       string       `json:"status"`
	CreatedAt    int64        `json:"created_at,omitempty"`
	ExitCode     *int         `json:"exit_code,omitempty"`
	// Executable is the file identity of argv[0] captured at submission
	// (TSA-02).  The acceptance UI warns when it is not root-only writable.
	Executable *ExecutableInfo `json:"executable,omitempty"`
}

// ExecutableInfo is the file identity of a pending command's executable
// (TSA-02), as the daemon captured it at submission.
type ExecutableInfo struct {
	RequestedPath    string `json:"requested_path"`
	ResolvedPath     string `json:"resolved_path"`
	UID              uint32 `json:"uid"`
	GID              uint32 `json:"gid"`
	Mode             uint32 `json:"mode"`
	RootOnlyWritable bool   `json:"root_only_writable"`
	// Warning is non-empty when the executable (or a directory on its path)
	// can be written by a non-root user.
	Warning string `json:"warning,omitempty"`
}

type DisplayEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DecodeRequest is the exported form of the strict request decoder, for
// sibling packages in this module (protocol re-exports it to the UI binary).
func DecodeRequest(line []byte) (Request, error) {
	return decodeRequest(line)
}

func errResponse(format string, args ...any) Response {
	return Response{OK: false, Error: fmt.Sprintf(format, args...)}
}

// readLine reads one bounded newline-terminated line.  It returns
// io.ErrShortBuffer when the line exceeds max.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > max {
			return nil, io.ErrShortBuffer
		}
		out = append(out, chunk...)
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err == nil:
			return bytes.TrimSuffix(out, []byte("\n")), nil
		case err == io.EOF:
			if len(out) == 0 {
				return nil, io.EOF
			}
			return out, nil
		default:
			return nil, err
		}
	}
}

// decodeRequest enforces the strict decoding rules above.
func decodeRequest(line []byte) (Request, error) {
	var req Request
	if len(bytes.TrimSpace(line)) == 0 {
		return req, errors.New("empty request")
	}
	if err := checkNoDuplicateKeys(line); err != nil {
		return req, err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("invalid request: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return req, errors.New("trailing data after request object")
	}
	return req, nil
}

// checkNoDuplicateKeys walks the JSON value and rejects an object with the same
// key twice (encoding/json silently keeps the last one).
func checkNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				seen := map[string]bool{}
				for dec.More() {
					kt, err := dec.Token()
					if err != nil {
						return err
					}
					k, ok := kt.(string)
					if !ok {
						return errors.New("object key is not a string")
					}
					if seen[k] {
						return fmt.Errorf("duplicate key %q", k)
					}
					seen[k] = true
					if err := walk(); err != nil {
						return err
					}
				}
				_, err = dec.Token() // closing }
				return err
			case '[':
				for dec.More() {
					if err := walk(); err != nil {
						return err
					}
				}
				_, err = dec.Token() // closing ]
				return err
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON value")
	}
	return nil
}

// ---------------------------------------------------------------- validation

func hasNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

func hasNULBytes(bs []byte) bool { return bytes.IndexByte(bs, 0) >= 0 }

// argvBytes validates argv and returns it as raw byte strings.
func argvBytes(argv []string) ([][]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("argv must not be empty")
	}
	if len(argv) > MaxArgv {
		return nil, fmt.Errorf("argv has more than %d entries", MaxArgv)
	}
	total := 0
	out := make([][]byte, len(argv))
	for i, a := range argv {
		if a == "" {
			return nil, fmt.Errorf("argv[%d] is empty", i)
		}
		if i == 0 && !filepath.IsAbs(a) {
			return nil, fmt.Errorf("argv[0] must be an absolute path, got %q", a)
		}
		if len(a) > MaxArgLen {
			return nil, fmt.Errorf("argv[%d] is longer than %d bytes", i, MaxArgLen)
		}
		if hasNUL(a) {
			return nil, fmt.Errorf("argv[%d] contains NUL", i)
		}
		total += len(a)
		out[i] = []byte(a)
	}
	if total > MaxArgvBytes {
		return nil, fmt.Errorf("argv is longer than %d bytes", MaxArgvBytes)
	}
	return out, nil
}

func validateCwd(cwd string) error {
	if cwd == "" {
		return errors.New("cwd is required")
	}
	if len(cwd) > MaxCwdLen {
		return fmt.Errorf("cwd is longer than %d bytes", MaxCwdLen)
	}
	if hasNUL(cwd) {
		return errors.New("cwd contains NUL")
	}
	if !filepath.IsAbs(cwd) {
		return errors.New("cwd must be absolute")
	}
	return nil
}

func validateReason(reason string) error {
	if len(reason) > MaxReasonLen {
		return fmt.Errorf("reason is longer than %d bytes", MaxReasonLen)
	}
	if hasNUL(reason) {
		return errors.New("reason contains NUL")
	}
	return nil
}

func validateIdentity(identity string) error {
	if identity == "" {
		return errors.New("identity is required")
	}
	if len(identity) > MaxIdentity {
		return fmt.Errorf("identity is longer than %d bytes", MaxIdentity)
	}
	if hasNUL(identity) {
		return errors.New("identity contains NUL")
	}
	return nil
}

// validateDevice bounds the stable device ID (the tailnet node's StableID)
// that approvals must present alongside the identity. It is validated with
// the same rules as the identity: opaque, bounded, NUL-free.
func validateDevice(device string) error {
	if device == "" {
		return errors.New("device is required")
	}
	if len(device) > MaxIdentity {
		return fmt.Errorf("device is longer than %d bytes", MaxIdentity)
	}
	if hasNUL(device) {
		return errors.New("device contains NUL")
	}
	return nil
}

// validateKey bounds the bootstrap URL key on the wire. The exact 32-byte
// shape is checked by the server (base64url decode + length).
func validateKey(key string) error {
	if key == "" {
		return errors.New("key is required")
	}
	if len(key) > MaxKeyLen {
		return fmt.Errorf("key is longer than %d bytes", MaxKeyLen)
	}
	if hasNUL(key) {
		return errors.New("key contains NUL")
	}
	return nil
}

func validateBlob(name, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", name)
	}
	if len(v) > MaxBlobField {
		return fmt.Errorf("%s is longer than %d bytes", name, MaxBlobField)
	}
	if hasNUL(v) {
		return fmt.Errorf("%s contains NUL", name)
	}
	return nil
}

func validateLabel(label string) error {
	if len(label) > MaxLabelLen {
		return fmt.Errorf("label is longer than %d bytes", MaxLabelLen)
	}
	if hasNUL(label) {
		return errors.New("label contains NUL")
	}
	return nil
}

func parseHexID(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("id is not hex: %w", err)
	}
	if len(b) != n {
		return nil, fmt.Errorf("id must be %d bytes", n)
	}
	return b, nil
}
