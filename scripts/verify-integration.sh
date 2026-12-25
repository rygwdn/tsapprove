#!/usr/bin/env bash
# TSA-17 local integration verification — unprivileged, no sudo, no tailnet.
#
#   1. scripts/build-release.sh builds the release archive (tsapprove,
#      tsapproved, tsapprove-ui) with provenance stamped; both binaries'
#      `version -buildinfo` output is checked against git HEAD and against
#      the binaries' own SHA-256.
#   2. `config check` passes on a generated example config.
#   3. daemon/e2e-single-binary.sh (the existing unprivileged e2e) runs green.
#   4. Real daemon (tsapprove daemon -dev) + real UI handler on temp
#      socket/state dirs: submit over the unix socket, fetch the approval
#      page over HTTP, deny it through the page's form endpoint, then assert
#      the audit log holds submit+deny for the id and `audit verify` passes.
#
# The production `tsapprove ui` binary starts a tsnet node and cannot serve
# without tailnet enrollment (an auth key / interactive login), so step 4
# serves the *same* app.Handler (same mux, admission and CSRF code, same
# daemon client) from a small throwaway harness in ui/cmd that substitutes a
# fixture WhoIs peer — the same fake-WhoIs wiring ui/app's own tests use —
# bound to loopback only. The harness source is generated under ui/cmd and
# always removed on exit; nothing is left in the tree.
#
# Usage: scripts/verify-integration.sh   (env KEEP_WORK=1 keeps the workdir)
set -uo pipefail
export PATH="/Users/ryanwooden/workspace/tools/go/bin:$HOME/go/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
export COPYFILE_DISABLE=1

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/tsapprove-verify.XXXXXX)"
HARNESS_DIR="$REPO/ui/cmd/tsapprove-verify-harness"
STATUS=0
DAEMON_PID=""
HARNESS_PID=""

step() { echo "== $*"; }
fail() { echo "FAIL: $*" >&2; STATUS=1; exit 1; }

cleanup() {
  local rc=$?
  if [ -n "$HARNESS_PID" ]; then kill "$HARNESS_PID" 2>/dev/null; wait "$HARNESS_PID" 2>/dev/null; fi
  if [ -n "$DAEMON_PID" ]; then kill "$DAEMON_PID" 2>/dev/null; wait "$DAEMON_PID" 2>/dev/null; fi
  rm -rf "$HARNESS_DIR"
  if [ "$STATUS" -ne 0 ] || [ "${KEEP_WORK:-0}" = "1" ]; then
    echo "workdir kept at $WORK"
  else
    rm -rf "$WORK"
  fi
  # shellcheck disable=SC2086
  exit ${STATUS:-$rc}
}
trap cleanup EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}
field() { # field <key> <file-with-buildinfo-output>
  awk -v k="$1" -F': ' '$1==k{print $2; exit}' "$2"
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
UID_NOW="$(id -u)"

# ---------------------------------------------------------- 1. build + buildinfo
step "build-release (host platform archive + stamped provenance)"
bash "$REPO/scripts/build-release.sh" "$WORK/dist" >"$WORK/build-release.log" 2>&1 \
  || { cat "$WORK/build-release.log"; fail "build-release.sh"; }
cat "$WORK/build-release.log"
ARCHIVE_DIR="$(cd "$WORK/dist" && ls -d tsapprove_*_*_* | head -n1)"
[ -n "$ARCHIVE_DIR" ] || fail "no archive dir in $WORK/dist"
mkdir -p "$WORK/extract"
tar -xzf "$WORK/dist/$ARCHIVE_DIR.tar.gz" -C "$WORK/extract"
BIN="$WORK/extract/$ARCHIVE_DIR"
for b in tsapprove tsapproved tsapprove-ui; do
  [ -x "$BIN/$b" ] || fail "extracted archive missing $b"
done
(cd "$WORK/dist" && sha256sum -c "$ARCHIVE_DIR.tar.gz.sha256" >/dev/null 2>&1) \
  || (cd "$WORK/dist" && shasum -a 256 -c "$ARCHIVE_DIR.tar.gz.sha256" >/dev/null) \
  || fail "archive sha256 does not verify"
(cd "$WORK/extract" && sha256sum -c "$WORK/dist/$ARCHIVE_DIR.bin.sums" >/dev/null 2>&1) \
  || (cd "$WORK/extract" && shasum -a 256 -c "$WORK/dist/$ARCHIVE_DIR.bin.sums" >/dev/null) \
  || fail "per-binary sha256 lines do not verify"

HEAD_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
check_buildinfo() { # check_buildinfo <label> <buildinfo-output-file> <binary>
  local label="$1" info_file="$2" binary="$3"
  local got_commit got_sha want_sha
  got_commit="$(field commit "$info_file")"
  got_sha="$(field sha256 "$info_file")"
  want_sha="$(sha256_file "$binary")"
  echo "--- $label buildinfo"; cat "$info_file"
  [ "$got_commit" = "$HEAD_COMMIT" ] || fail "$label commit=$got_commit, want git HEAD $HEAD_COMMIT"
  [ "$got_sha" = "$want_sha" ] || fail "$label sha256=$got_sha, want $want_sha (its own file)"
}
"$BIN/tsapprove" version -buildinfo >"$WORK/tsapprove.buildinfo" || fail "tsapprove version -buildinfo"
check_buildinfo tsapprove "$WORK/tsapprove.buildinfo" "$BIN/tsapprove"
"$BIN/tsapprove-ui" -buildinfo >"$WORK/tsapprove-ui.buildinfo" 2>"$WORK/ui-buildinfo.err" \
  || fail "tsapprove-ui -buildinfo: $(cat "$WORK/ui-buildinfo.err")"
check_buildinfo tsapprove-ui "$WORK/tsapprove-ui.buildinfo" "$BIN/tsapprove-ui"
grep -q '^version: ' "$WORK/tsapprove.buildinfo" && grep -q '^go_version: go' "$WORK/tsapprove.buildinfo" \
  || fail "buildinfo missing version/go_version fields"
step "buildinfo OK (commit $HEAD_COMMIT, binary SHA-256 self-consistent)"

# ---------------------------------------------------------- 2. config check
step "config check on generated example config"
mkdir -p "$WORK/example/var/run/tsapprove" "$WORK/example/var/lib/tsapprove"
sed -e "s|@PREFIX@|$WORK/example|g" -e "s|@UI_FQDN@|approve.example.ts.net|g" \
  "$REPO/examples/config.example.toml" >"$WORK/example.toml"
awk -v u="$UID_NOW" '/^ui_uid =/{print "ui_uid = "u; next}{print}' "$WORK/example.toml" >"$WORK/example.toml.tmp" \
  && cat "$WORK/example.toml.tmp" >"$WORK/example.toml"
"$BIN/tsapprove" config check -c "$WORK/example.toml" || fail "config check on generated example"

# ---------------------------------------------------------- 3. existing e2e
step "existing e2e-single-binary.sh (unprivileged; no sudo needed)"
# The e2e script builds with GOFLAGS=-mod=mod, which can churn go.mod/go.sum
# (e.g. promoting x/term). Snapshot and restore so verification never leaves
# the tree dirty.
mkdir -p "$WORK/gomod-snap"
for f in daemon/go.mod daemon/go.sum ui/go.mod ui/go.sum; do
  cp "$REPO/$f" "$WORK/gomod-snap/$(echo "$f" | tr '/' '_')" 2>/dev/null || true
done
restore_gomod() {
  for f in daemon/go.mod daemon/go.sum ui/go.mod ui/go.sum; do
    snap="$WORK/gomod-snap/$(echo "$f" | tr '/' '_')"
    [ -f "$snap" ] && cp "$snap" "$REPO/$f"
  done
}
if bash "$REPO/daemon/e2e-single-binary.sh" >"$WORK/e2e.log" 2>&1; then
  restore_gomod
  tail -n 3 "$WORK/e2e.log"
else
  restore_gomod
  echo "NOTE: e2e-single-binary.sh failed in this environment (it needs no sudo;" >&2
  echo "      reporting its tail and failing the run so the cause is visible):" >&2
  tail -n 30 "$WORK/e2e.log" >&2
  fail "e2e-single-binary.sh"
fi

# ---------------------------------------------------------- 4. daemon + UI flow
step "stage prefix (setup -dev) and seed fixture credential binding"
"$BIN/tsapprove" setup -dev -prefix "$WORK/prefix" -group-gid "$(id -g)" \
  -fqdn "approve.example.ts.net" \
  -host-stable-id "0000000000000000000000000000000000000000000000000000000000000000" \
  -policy-identities "alice@example.com" >"$WORK/setup.log" 2>&1 \
  || { cat "$WORK/setup.log"; fail "setup -dev staging"; }
CFG="$WORK/prefix/etc/tsapprove/config.toml"
[ -f "$CFG" ] || fail "staged config missing"
# The staged config deliberately carries ui_uid = 0; the local harness runs
# as this user, so bind ui_uid to it (the real UI service account's uid in a
# deployment) — daemon UI-method auth is exact-uid.
awk -v u="$UID_NOW" '/^ui_uid =/{print "ui_uid = "u; next}{print}' "$CFG" >"$CFG.tmp" \
  && cat "$CFG.tmp" >"$CFG" && rm -f "$CFG.tmp"
cfg_get() { awk -F= -v k="$1" '{key=$1; gsub(/^[ \t]+|[ \t]+$/, "", key); if (key==k) {v=$0; sub(/^[^=]*=/, "", v); gsub(/[ \t"]/, "", v); print v; exit}}' "$CFG"; }
SOCK="$(cfg_get socket)"; AUDIT_LOG="$(cfg_get audit_log)"; CREDS_FILE="$(cfg_get creds_file)"
mkdir -p "$(dirname "$SOCK")" "$(dirname "$CREDS_FILE")" "$WORK/ui-state"
# Fixture binding (alice@example.com, stb-alice): lets gateNarrowed admit the
# harness peer and the daemon's checkApprover pass the policy half. The key
# is empty — deny never verifies an assertion; approval would still require
# a real enrolled passkey, which this local check does not exercise.
umask 077
printf '%s\n' '{"version":1,"credentials":[{"id":"AAECAwQFBgcICQoLDA0ODw==","key":{},"bound_identity":"alice@example.com","bound_device":"stb-alice","label":"verify-integration fixture","created_at":"2026-01-01T00:00:00Z"}]}' >"$CREDS_FILE"
chmod 600 "$CREDS_FILE" || true

step "start daemon (dev mode) on $SOCK"
"$BIN/tsapprove" daemon -dev -config "$CFG" >"$WORK/daemon.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do
  [ -S "$SOCK" ] && "$BIN/tsapprove" ping -s "$SOCK" >/dev/null 2>&1 && break
  kill -0 "$DAEMON_PID" 2>/dev/null || { cat "$WORK/daemon.log"; fail "daemon exited during startup"; }
  sleep 0.2
done
[ -S "$SOCK" ] || { cat "$WORK/daemon.log"; fail "daemon socket never appeared"; }
"$BIN/tsapprove" ping -s "$SOCK" >/dev/null || fail "daemon ping"

step "start UI handler harness (real app.Handler, fixture WhoIs, loopback only)"
mkdir -p "$HARNESS_DIR"
cat >"$HARNESS_DIR/main.go" <<'GOEOF'
// Throwaway loopback harness generated by scripts/verify-integration.sh:
// serves the production app.Handler (same mux/admission/CSRF/daemon client)
// with a fixture WhoIs peer, because the production `tsapprove ui` needs a
// live tsnet node. Deleted on script exit; never shipped.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"tsapprove/policy"
	"tsapprove/ui/app"
)

type fixtureWhoIs struct{}

func (fixtureWhoIs) WhoIs(_ context.Context, _ string) (*apitype.WhoIsResponse, error) {
	ip := netip.MustParseAddr("127.0.0.1")
	return &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID:  tailcfg.StableNodeID("stb-alice"),
			Addresses: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())},
		},
		UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
		CapMap: tailcfg.PeerCapMap{
			peercap.Cap("example.com/cap/tsapprove"): []tailcfg.RawMessage{`{"role":"approver"}`},
		},
	}, nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: harness <daemon-socket> <ui-state-dir>")
		os.Exit(2)
	}
	cfg := app.Config{
		SocketPath: os.Args[1],
		FQDN:       "approve.example.ts.net",
		Tag:        "tag:tsapprove-web",
		StateDir:   os.Args[2],
		Addr:       ":443",
		CapName:    "example.com/cap/tsapprove",
		Policy: policy.Policy{
			RequiredRole: "approver",
			Identities:   []string{"alice@example.com"},
		},
	}
	h, err := app.NewHandler(cfg, app.NewClient(cfg.SocketPath), fixtureWhoIs{}, "stb-self-node", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness:", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness listen:", err)
		os.Exit(1)
	}
	fmt.Printf("LISTEN %s\n", ln.Addr().String())
	if err := http.Serve(ln, h.Mux()); err != nil {
		fmt.Fprintln(os.Stderr, "harness serve:", err)
		os.Exit(1)
	}
}
GOEOF
(cd "$REPO/ui" && GOFLAGS=-mod=mod GOPROXY=off go build -o "$WORK/ui-harness" ./cmd/tsapprove-verify-harness) \
  || fail "building UI harness"
"$WORK/ui-harness" "$SOCK" "$WORK/ui-state" >"$WORK/ui-harness.log" 2>&1 &
HARNESS_PID=$!
UI_ADDR=""
for _ in $(seq 1 50); do
  UI_ADDR="$(awk '/^LISTEN /{print $2; exit}' "$WORK/ui-harness.log")"
  [ -n "$UI_ADDR" ] && break
  kill -0 "$HARNESS_PID" 2>/dev/null || { cat "$WORK/ui-harness.log"; fail "UI harness exited during startup"; }
  sleep 0.2
done
[ -n "$UI_ADDR" ] || { cat "$WORK/ui-harness.log"; fail "UI harness never listened"; }
echo "UI harness on http://$UI_ADDR"

step "submit a request over the unix socket"
"$BIN/tsapprove" submit -s "$SOCK" -d "$WORK" -r "verify-integration local check" -- /bin/echo verify-integration \
  >"$WORK/submit.out" 2>&1 || { cat "$WORK/submit.out"; fail "submit"; }
ID="$(awk '/^id:/{print $2; exit}' "$WORK/submit.out")"
case "$ID" in (*[!0-9a-f]*|"") fail "submit id malformed: $(cat "$WORK/submit.out")";; esac
echo "submitted id=$ID"

step "fetch the UI approval page and deny through it"
PAGE_OK=0
for _ in $(seq 1 50); do
  if curl -s -o "$WORK/page.html" -w '%{http_code}' "http://$UI_ADDR/a/$ID" 2>/dev/null | grep -q '^200$' \
     && grep -q 'Root approval request' "$WORK/page.html"; then
    PAGE_OK=1; break
  fi
  sleep 0.2
done
[ "$PAGE_OK" = "1" ] || fail "approval page never rendered (see $WORK/page.html)"
grep -q "/a/$ID/deny" "$WORK/page.html" || fail "approval page missing the deny form"
curl -s -X POST \
  -H "Origin: https://approve.example.ts.net" -H "Sec-Fetch-Site: same-origin" \
  -H "Content-Type: application/x-www-form-urlencoded" --data "" \
  "http://$UI_ADDR/a/$ID/deny" >"$WORK/deny.html" || fail "deny POST transport"
grep -qi 'denied' "$WORK/deny.html" || { cat "$WORK/deny.html"; fail "deny response is not the denied confirmation"; }
echo "page fetched and request denied through the UI handler"

step "assert daemon-side outcome and audit log"
"$BIN/tsapprove" result -s "$SOCK" -i "$ID" -w 5s >"$WORK/result.out" 2>&1 \
  || { cat "$WORK/result.out"; fail "result after deny"; }
grep -q 'status: denied' "$WORK/result.out" || { cat "$WORK/result.out"; fail "result is not denied"; }
[ -f "$AUDIT_LOG" ] || fail "audit log missing at $AUDIT_LOG"
grep -q '"event":"submit"' "$AUDIT_LOG" || { cat "$AUDIT_LOG"; fail "audit log has no submit entry"; }
grep -q "\"event\":\"deny\"" "$AUDIT_LOG" || { cat "$AUDIT_LOG"; fail "audit log has no deny entry"; }
grep -q "\"id\":\"$ID\"" "$AUDIT_LOG" || fail "audit log has no entry for $ID"
"$BIN/tsapprove" audit verify -c "$CFG" || fail "audit verify"
kill "$HARNESS_PID" 2>/dev/null; wait "$HARNESS_PID" 2>/dev/null; HARNESS_PID=""
kill "$DAEMON_PID" 2>/dev/null; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=""

step "VERIFY-INTEGRATION PASS"
echo "exercised: build-release provenance + checksum verification (archive and per-binary),"
echo "  buildinfo self-consistency (commit == git HEAD, sha256 == binary file), config check,"
echo "  e2e-single-binary.sh, daemon submit -> UI page fetch -> UI deny -> result denied,"
echo "  audit submit+deny entries present, audit verify."
echo "not exercised (needs a live tailnet): production 'tsapprove ui' tsnet serving/enrollment;"
echo "  WebAuthn approve ceremony (deny needs no assertion). CI release workflow: unexercised until a tag push."
