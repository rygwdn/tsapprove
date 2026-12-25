package setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pinNixOSEnv forces the platform+detection seams the NixOS paths read.
func pinNixOSEnv(t *testing.T, goos string, nix bool) {
	t.Helper()
	oldGOOS, oldNix := runtimeGOOS, nixOSHost
	runtimeGOOS = goos
	nixOSHost = func() bool { return nix }
	t.Cleanup(func() { runtimeGOOS, nixOSHost = oldGOOS, oldNix })
}

func TestParseNixOSOsRelease(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"nixos", "NAME=NixOS\nID=nixos\nID_LIKE=\"\"\n", true},
		{"nixos quoted", "ID=\"nixos\"\n", true},
		{"debian", "NAME=Debian\nID=debian\nID_LIKE=debian\n", false},
		{"arch-like nixos substring", "ID=nixos-fork\n", false},
		{"no id", "NAME=Something\n", false},
		{"id_like only", "ID_LIKE=nixos\n", false},
		{"empty", "", false},
	} {
		if got := parseNixOSOsRelease(tc.in); got != tc.want {
			t.Errorf("%s: parseNixOSOsRelease = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOnNixOSGate(t *testing.T) {
	p := Plan{}
	pinNixOSEnv(t, "linux", true)
	if !p.onNixOS() {
		t.Fatal("linux + nixOS detection must be a NixOS host")
	}
	p.Dev = true
	if p.onNixOS() {
		t.Fatal("-dev staging must never take the NixOS system path")
	}
	p.Dev = false
	runtimeGOOS = "darwin"
	if p.onNixOS() {
		t.Fatal("darwin must never be NixOS, even if detection says so")
	}
	runtimeGOOS = "linux"
	nixOSHost = func() bool { return false }
	if p.onNixOS() {
		t.Fatal("non-NixOS linux must keep the imperative path")
	}
}

// Phase 1: on a NixOS host whose declarative accounts do not exist yet,
// setup must emit the NixOS module and stop — no useradd/groupadd/usermod/
// systemctl, no config, no login.
func TestRunNixOSPhase1EmitsModuleOnly(t *testing.T) {
	pinNixOSEnv(t, "linux", true)
	prefix := t.TempDir()
	ops := newFakeOps()
	p := Plan{
		Prefix:      prefix,
		Group:       DefaultGroupName,
		UIUser:      DefaultUIUserName,
		UIStateDir:  filepath.Join(prefix, "var/lib/tsapprove-ui"),
		FQDN:        "approve.example.ts.net",
		ApplySystem: true,
		Operator:    "ryan",
	}
	var out bytes.Buffer
	res, err := Run(p, ops, fakeLogin, neverBoot, &out)
	if err != nil {
		t.Fatalf("phase-1 run: %v", err)
	}
	if len(ops.created) != 0 || len(ops.added) != 0 || len(ops.registered) != 0 {
		t.Fatalf("NixOS phase 1 performed imperative system ops: created=%v added=%v registered=%v events=%v",
			ops.created, ops.added, ops.registered, ops.events)
	}
	modPath := filepath.Join(prefix, "share/tsapprove/nixos/tsapprove.nix")
	mod, err := os.ReadFile(modPath)
	if err != nil {
		t.Fatalf("module not emitted at %s: %v", modPath, err)
	}
	for _, want := range []string{
		"users.groups.tsapprove",
		"users.users.tsapprove-ui",
		"systemd.services.tsapprove-daemon",
		"systemd.services.tsapprove-ui",
		"RuntimeDirectoryMode = \"0750\"",
		"StateDirectoryMode = \"0700\"",
		"User = \"tsapprove-ui\"",
		"approve.example.ts.net",
	} {
		if !strings.Contains(string(mod), want) {
			t.Errorf("emitted module missing %q:\n%s", want, mod)
		}
	}
	if _, err := os.Stat(filepath.Join(prefix, "etc/tsapprove/config.toml")); !os.IsNotExist(err) {
		t.Errorf("phase 1 must not write config.toml yet (stat err = %v)", err)
	}
	joined := strings.Join(res.Next, "\n") + out.String()
	if !strings.Contains(joined, "nixos-rebuild") {
		t.Errorf("phase 1 next steps must say to rebuild with NixOS:\n%s", joined)
	}
}

// Phase 2: the declarative accounts exist (the module was imported and the
// host rebuilt). Setup writes the config and re-emits the module, but must
// not run any imperative provisioning or service registration, and must not
// open the bootstrap window (the Nix-managed daemon is not restarted yet).
func TestRunNixOSPhase2SkipsImperativeOps(t *testing.T) {
	pinNixOSEnv(t, "linux", true)
	prefix := t.TempDir()
	ops := newFakeOps()
	ops.groups[DefaultGroupName] = 4242
	ops.users[DefaultUIUserName] = [2]uint32{4243, 4242}
	p := Plan{
		Prefix:           prefix,
		Group:            DefaultGroupName,
		GroupGID:         4242,
		UIUser:           DefaultUIUserName,
		UIStateDir:       filepath.Join(prefix, "var/lib/tsapprove-ui"),
		FQDN:             "approve.example.ts.net",
		HostStableID:     testStableID,
		PolicyIdentities: []string{"approver@example.org"},
		ApplySystem:      true,
		Operator:         "ryan",
	}
	var out bytes.Buffer
	res, err := Run(p, ops, fakeLogin, neverBoot, &out)
	if err != nil {
		t.Fatalf("phase-2 run: %v\nout: %s", err, out.String())
	}
	if len(ops.created) != 0 || len(ops.added) != 0 || len(ops.registered) != 0 {
		t.Fatalf("NixOS phase 2 performed imperative system ops: created=%v added=%v registered=%v events=%v",
			ops.created, ops.added, ops.registered, ops.events)
	}
	if _, err := os.Stat(filepath.Join(prefix, "etc/tsapprove/config.toml")); err != nil {
		t.Fatalf("phase 2 must write the config: %v", err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "share/tsapprove/nixos/tsapprove.nix")); err != nil {
		t.Fatalf("phase 2 must emit the module: %v", err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "share/tsapprove/systemd")); !os.IsNotExist(err) {
		t.Errorf("phase 2 must not stage systemd units that NixOS activation would clobber (stat err = %v)", err)
	}
	joined := strings.Join(res.System, "\n") + strings.Join(res.Next, "\n")
	for _, want := range []string{"NixOS", "nixos-rebuild", "bootstrap enroll"} {
		if !strings.Contains(joined, want) {
			t.Errorf("phase-2 reporting missing %q:\n%s", want, joined)
		}
	}
}

// The generated module and the checked-in packaging copy must agree on the
// security-relevant shape; neither may drift into a mutable-users or
// world-writable-runtime-dir configuration.
func TestNixOSModuleShape(t *testing.T) {
	prefix := t.TempDir()
	p := planFor(prefix)
	p.Dev = false
	tg, err := p.resolve()
	if err != nil {
		t.Fatal(err)
	}
	mod := nixosModule(tg, p)
	for _, want := range []string{
		"isSystemUser = true",
		"Group = \"tsapprove\"",
		"RuntimeDirectory = \"tsapprove\"",
		"RuntimeDirectoryMode = \"0750\"",
		"StateDirectory = \"tsapprove\"",
		"StateDirectory = \"tsapprove-ui\"",
		"ProtectSystem = \"strict\"",
		"RestrictAddressFamilies",
	} {
		if !strings.Contains(mod, want) {
			t.Errorf("generated module missing %q:\n%s", want, mod)
		}
	}
	if strings.Contains(mod, "RuntimeDirectoryMode = \"0755\"") {
		t.Errorf("generated module must not make the socket dir world-traversable:\n%s", mod)
	}
	checkedIn, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "nixos", "tsapprove.nix"))
	if err != nil {
		t.Fatalf("checked-in module missing: %v", err)
	}
	for _, want := range []string{"RuntimeDirectoryMode", "StateDirectoryMode", "isSystemUser = true"} {
		if !strings.Contains(string(checkedIn), want) {
			t.Errorf("checked-in module missing %q", want)
		}
	}
}
