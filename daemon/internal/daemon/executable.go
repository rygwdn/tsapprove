package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ExecIdentity is the file identity of the executable an approval names
// (TSA-02).  The signed statement binds the argv bytes; this binds the file
// those bytes point at: captured when the request is submitted, shown to the
// operator as part of the approval page, and re-checked immediately before
// dispatch.  A replaced file (new inode), a retargeted symlink, a swapped
// directory, or an edited file (size/mtime) all change this identity and make
// the daemon refuse to run.
//
// It deliberately does not pin interpreter, package or config files the
// executable reads: those are outside what a path can name, which is why the
// UI warns when the executable is not writable by root only and why the
// operator is expected to read the command before approving it.
type ExecIdentity struct {
	RequestedPath string // argv[0] as submitted (absolute)
	ResolvedPath  string // argv[0] after resolving symlinks
	Dev           uint64
	Ino           uint64
	ParentDev     uint64 // the directory holding the resolved file
	ParentIno     uint64
	Size          int64
	MtimeNS       int64
	Mode          uint32
	UID           uint32
	GID           uint32
	// RootOnlyWritable is true when the executable and every directory on
	// its resolved path are owned by root and not group/other writable.
	RootOnlyWritable bool
	// NotRootOnlyReason names the first component that is not root-only
	// writable ("" when RootOnlyWritable).
	NotRootOnlyReason string
}

// InspectExecutable resolves path (following symlinks) and captures the file
// identity of the executable it names.  It refuses a relative path and a
// non-regular file.
func InspectExecutable(path string) (ExecIdentity, error) {
	if path == "" {
		return ExecIdentity{}, errors.New("executable path is empty")
	}
	if !filepath.IsAbs(path) {
		return ExecIdentity{}, fmt.Errorf("executable %q must be an absolute path", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ExecIdentity{}, fmt.Errorf("resolve %q: %v", path, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return ExecIdentity{}, fmt.Errorf("stat %q: %v", resolved, err)
	}
	if !fi.Mode().IsRegular() {
		return ExecIdentity{}, fmt.Errorf("executable %q is not a regular file", resolved)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ExecIdentity{}, fmt.Errorf("stat %q: no file identity", resolved)
	}
	id := ExecIdentity{
		RequestedPath: path,
		ResolvedPath:  resolved,
		Dev:           uint64(st.Dev),
		Ino:           uint64(st.Ino),
		Size:          fi.Size(),
		MtimeNS:       mtimeNS(st),
		Mode:          uint32(st.Mode),
		UID:           st.Uid,
		GID:           st.Gid,
	}
	if pfi, err := os.Stat(filepath.Dir(resolved)); err == nil {
		if pst, ok := pfi.Sys().(*syscall.Stat_t); ok {
			id.ParentDev, id.ParentIno = uint64(pst.Dev), uint64(pst.Ino)
		}
	}
	id.RootOnlyWritable, id.NotRootOnlyReason = rootOnlyWritable(resolved)
	return id, nil
}

// rootOnlyWritable walks the resolved executable and every directory up to
// "/" and reports the first component that a non-root user could write.
func rootOnlyWritable(resolved string) (bool, string) {
	cur := resolved
	for {
		fi, err := os.Stat(cur)
		if err != nil {
			return false, fmt.Sprintf("%s: %v", cur, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return false, fmt.Sprintf("%s: no file identity", cur)
		}
		if st.Uid != 0 {
			return false, fmt.Sprintf("%s is owned by uid %d, not root", cur, st.Uid)
		}
		if mode := uint32(st.Mode); mode&0o022 != 0 {
			return false, fmt.Sprintf("%s has mode %04o (group or other writable)", cur, mode&0o7777)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return true, ""
		}
		cur = parent
	}
}

// Warning is the operator-facing warning shown when the executable is not
// root-only writable; empty when it is.
func (e ExecIdentity) Warning() string {
	if e.RootOnlyWritable {
		return ""
	}
	reason := e.NotRootOnlyReason
	if reason == "" {
		reason = "not writable by root only"
	}
	return fmt.Sprintf("The executable %s is not writable by root only (%s). "+
		"A non-root user can change it between your approval and its execution. "+
		"Check the command carefully before approving.", e.ResolvedPath, reason)
}

// Same reports whether o is the same executable file as e.
func (e ExecIdentity) Same(o ExecIdentity) bool {
	return e.ResolvedPath == o.ResolvedPath &&
		e.Dev == o.Dev && e.Ino == o.Ino &&
		e.ParentDev == o.ParentDev && e.ParentIno == o.ParentIno &&
		e.Size == o.Size && e.MtimeNS == o.MtimeNS &&
		e.Mode == o.Mode && e.UID == o.UID && e.GID == o.GID
}

func (e ExecIdentity) describe() string {
	return fmt.Sprintf("%s (dev %d ino %d uid %d gid %d mode %04o size %d mtime %d)",
		e.ResolvedPath, e.Dev, e.Ino, e.UID, e.GID, e.Mode&0o7777, e.Size, e.MtimeNS)
}
