package setup

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TSA-16 golden-file + structural tests for the generated Linux execution
// context. The goldens pin the EXACT units (default SAFE and RELAXED,
// daemon and UI): any sandbox-axis change — a dropped directive, a widened
// ReadWritePaths, a re-worded trade-off — shows up as a diff here and must
// be deliberate. Regenerate with: go test ./internal/setup/ -run 'TestLinuxUnit' -update
// Structural validity (parsed section.key=value, no duplicate directives,
// every non-comment line well-formed) is checked independently of the
// goldens on the real production paths (serviceDefs via Run against a fake
// Ops), so a golden edit cannot smuggle in an invalid unit.
//
// NOTE: these are generation-side checks. Nothing here runs systemd; the
// units are structurally valid by construction and pinned byte-for-byte,
// but `systemd-analyze verify` belongs in CI on a Linux runner (SPEC §4).

var updateUnits = flag.Bool("update", false, "update golden unit files (TestLinuxUnit* only)")

func goldenTarget() targets {
	return targets{
		prefix:     "/golden-prefix",
		etcDir:     "/golden-prefix/etc/tsapprove",
		stateDir:   "/golden-prefix/var/lib/tsapprove",
		runDir:     "/golden-prefix/var/run/tsapprove",
		uiStateDir: "/golden-prefix/var/lib/tsapprove-ui",
		bin:        "/golden-prefix/bin/tsapprove",
		shareDir:   "/golden-prefix/share/tsapprove",
		configPath: "/golden-prefix/etc/tsapprove/config.toml",
	}
}

func goldenPlan() Plan {
	return Plan{
		Group:            DefaultGroupName,
		GroupGID:         4242,
		UIUser:           DefaultUIUserName,
		FQDN:             "approve.example.ts.net",
		PolicyIdentities: []string{"approver@example.org"},
		Operator:         "ryan",
	}
}

func writeOrCompareGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateUnits {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s unreadable (%v) — regenerate with -update", name, err)
	}
	if got != string(want) {
		t.Errorf("generated unit differs from golden %s.\n--- golden ---\n%s\n--- generated ---\n%s\n(regenerate with -update if deliberate)", name, want, got)
	}
}

func TestLinuxUnitGoldens(t *testing.T) {
	tg := goldenTarget()
	safe, relaxed := goldenPlan(), goldenPlan()
	relaxed.RelaxedUnits = true
	writeOrCompareGolden(t, "daemon-unit-safe.service", daemonUnit(tg, safe))
	writeOrCompareGolden(t, "daemon-unit-relaxed.service", daemonUnit(tg, relaxed))
	writeOrCompareGolden(t, "ui-unit-safe.service", uiUnit(tg, safe))
	writeOrCompareGolden(t, "ui-unit-relaxed.service", uiUnit(tg, relaxed))
}

// assertValidUnit parses a generated unit the way systemd would loosely do
// it: section headers, key=value lines, no duplicate directive in a
// section, no stray text.
func assertValidUnit(t *testing.T, name, body string) {
	t.Helper()
	section := ""
	seen := map[string]bool{}
	for i, raw := range strings.Split(body, "\n") {
		ln := strings.TrimSpace(raw)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.HasPrefix(ln, "[") {
			if !strings.HasSuffix(ln, "]") || len(ln) < 3 {
				t.Errorf("%s:%d: malformed section header %q", name, i+1, ln)
			}
			section = ln
			seen = map[string]bool{}
			continue
		}
		k, _, ok := strings.Cut(ln, "=")
		if !ok || strings.TrimSpace(k) == "" {
			t.Errorf("%s:%d: not key=value: %q", name, i+1, ln)
			continue
		}
		key := section + " " + strings.TrimSpace(k)
		if seen[key] {
			t.Errorf("%s:%d: duplicate directive %q", name, i+1, key)
		}
		seen[key] = true
	}
}

// TestLinuxUnitStructure validates the units the production path actually
// stages (Run against the thread fake with linux pinned), for both profiles.
func TestLinuxUnitStructure(t *testing.T) {
	for _, relaxed := range []bool{false, true} {
		pinNixOSEnv(t, "linux", false)
		prefix := t.TempDir()
		p := planFor(prefix)
		p.ApplySystem = false
		p.RelaxedUnits = relaxed
		var out strings.Builder
		if _, err := Run(p, newFakeOps(), fakeLogin, neverBoot, &out); err != nil {
			t.Fatalf("relaxed=%v: run: %v", relaxed, err)
		}
		for _, unit := range []string{SystemdDaemonUnit, "tsapprove-ui.service"} {
			b, err := os.ReadFile(filepath.Join(prefix, "share/tsapprove/systemd", unit))
			if err != nil {
				t.Fatalf("relaxed=%v: staged %s: %v", relaxed, unit, err)
			}
			assertValidUnit(t, unit, string(b))
			profile := "SAFE (default; TSA-16, SPEC §4)"
			if relaxed {
				profile = "RELAXED Linux service profile (--relaxed-units, TSA-16)"
			}
			if !strings.Contains(string(b), profile) {
				t.Errorf("relaxed=%v: %s missing profile label %q", relaxed, unit, profile)
			}
		}
	}
}

// TestLinuxProfiles pins the semantics the goldens spell out: the SAFE
// profile sets every axis, the RELAXED profile drops exactly those four
// while keeping privilege/UMask/directory modes, and the trade-off is
// stated in the unit itself.
func TestLinuxProfiles(t *testing.T) {
	tg := goldenTarget()
	safeDaemon := daemonUnit(tg, goldenPlan())
	for _, want := range []string{
		"ProtectSystem=strict", "PrivateTmp=yes", "RestrictAddressFamilies=AF_UNIX AF_LOCAL",
		"ReadOnlyPaths=/usr/local/bin /etc/tsapprove",
		"ReadWritePaths=/var/lib/tsapprove /var/run/tsapprove /var/log",
		"NoNewPrivileges=no", "UMask=0027",
	} {
		if !strings.Contains(safeDaemon, want) {
			t.Errorf("safe daemon unit missing %q", want)
		}
	}

	rp := goldenPlan()
	rp.RelaxedUnits = true
	relaxedDaemon := daemonUnit(tg, rp)
	for _, banned := range []string{
		"ProtectSystem=strict", "PrivateTmp=yes", "RestrictAddressFamilies=AF_UNIX",
		"ReadOnlyPaths=", "ReadWritePaths=",
	} {
		if strings.Contains(relaxedDaemon, banned) {
			t.Errorf("relaxed daemon unit must not contain %q", banned)
		}
	}
	for _, want := range []string{
		"RELAXED Linux service profile (--relaxed-units",
		"ProtectSystem=no", "PrivateTmp=no", "RestrictAddressFamilies=\n",
		"TRADE-OFF", "UMask=0027", "NoNewPrivileges=no",
	} {
		if !strings.Contains(relaxedDaemon, want) {
			t.Errorf("relaxed daemon unit missing %q", want)
		}
	}

	safeUI := uiUnit(tg, goldenPlan())
	for _, want := range []string{
		"ProtectSystem=strict", "PrivateTmp=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"ReadWritePaths=/golden-prefix/var/lib/tsapprove-ui",
		"NoNewPrivileges=yes", "UMask=0027",
	} {
		if !strings.Contains(safeUI, want) {
			t.Errorf("safe UI unit missing %q", want)
		}
	}
	relaxedUI := uiUnit(tg, rp)
	for _, banned := range []string{"ProtectSystem=strict", "PrivateTmp=yes", "RestrictAddressFamilies=AF_UNIX"} {
		if strings.Contains(relaxedUI, banned) {
			t.Errorf("relaxed UI unit must not contain %q", banned)
		}
	}
	for _, want := range []string{"RELAXED Linux service profile (--relaxed-units", "TRADE-OFF", "NoNewPrivileges=yes"} {
		if !strings.Contains(relaxedUI, want) {
			t.Errorf("relaxed UI unit missing %q", want)
		}
	}
}

// TestNixOSModuleProfiles pins the module side of the same single source:
// safe = strict/families/carve-outs; relaxed = explicit offs + trade-off.
func TestNixOSModuleProfiles(t *testing.T) {
	tg := goldenTarget()
	mod := nixosModule(tg, goldenPlan())
	for _, want := range []string{
		"ProtectSystem = \"strict\"",
		"RestrictAddressFamilies = [ \"AF_UNIX\" \"AF_LOCAL\" ]",
		"ReadOnlyPaths",
	} {
		if !strings.Contains(mod, want) {
			t.Errorf("safe NixOS module missing %q:\n%s", want, mod)
		}
	}
	rp := goldenPlan()
	rp.RelaxedUnits = true
	mod = nixosModule(tg, rp)
	for _, banned := range []string{"\"strict\"", "ReadOnlyPaths =", "ReadWritePaths ="} {
		if strings.Contains(mod, banned) {
			t.Errorf("relaxed NixOS module must not contain %q:\n%s", banned, mod)
		}
	}
	for _, want := range []string{
		"RELAXED Linux service profile",
		"ProtectSystem = false;", "PrivateTmp = false;", "RestrictAddressFamilies = [ ];",
		"TRADE-OFF",
	} {
		if !strings.Contains(mod, want) {
			t.Errorf("relaxed NixOS module missing %q:\n%s", want, mod)
		}
	}
}
