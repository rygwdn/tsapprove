package app

import (
	"net/http"
	"strings"
	"testing"

	"tsapprove/protocol"
)

// TSA-02: the approval page shows a prominent warning when the executable the
// statement names is not writable by root only.
func TestApprovalPageWarnsWhenExecutableNotRootOnly(t *testing.T) {
	id := mustID(t, 21)
	warning := "The executable /opt/homebrew/Cellar/tool/1.0/bin/tool is not writable by root only " +
		"(/opt/homebrew is owned by uid 501, not root). Check the command carefully before approving."
	_, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Challenge: "aa55", Rendered: "argv: /opt/homebrew/bin/tool\n", Status: "pending",
			Executable: &protocol.ExecutableInfo{
				RequestedPath:    "/opt/homebrew/bin/tool",
				ResolvedPath:     "/opt/homebrew/Cellar/tool/1.0/bin/tool",
				UID:              501,
				GID:              20,
				Mode:             0o755,
				RootOnlyWritable: false,
				Warning:          warning,
			},
		}})
	})
	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		`class="exec-warning"`,
		"Warning: executable not writable by root only",
		warning,
		"/opt/homebrew/Cellar/tool/1.0/bin/tool",
		"uid 501 gid 20",
		"not root only",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("approval page is missing %q", want)
		}
	}
}

// A root-only executable has no warning banner and is shown as root only.
func TestApprovalPageNoWarningWhenExecutableRootOnly(t *testing.T) {
	id := mustID(t, 22)
	_, ts := newTestUI(t, func(s *stubDaemon, _ *Config) {
		s.setPending([]protocol.PendingInfo{{
			ID: id, Challenge: "aa55", Rendered: "argv: /usr/bin/apt-get\n", Status: "pending",
			Executable: &protocol.ExecutableInfo{
				RequestedPath:    "/usr/bin/apt-get",
				ResolvedPath:     "/usr/bin/apt-get",
				UID:              0,
				GID:              0,
				Mode:             0o755,
				RootOnlyWritable: true,
			},
		}})
	})
	resp, err := http.Get(ts.URL + "/a/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readAll2(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(body, `class="exec-warning"`) {
		t.Error("root-only executable produced a warning banner")
	}
	if !strings.Contains(body, "root only") {
		t.Error("approval page does not show the root-only executable status")
	}
	if strings.Contains(body, "not root only") {
		t.Error("root-only executable shown as not root only")
	}
}
