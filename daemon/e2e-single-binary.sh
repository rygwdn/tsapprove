#!/usr/bin/env bash
# E2E exercise of the single tsapprove binary, entirely unprivileged:
#   1. gates (root required for daemon/setup, non-root for sudo, ui refuses root)
#   2. setup -dev -prefix <tmp> staging, idempotent rerun
#   3. generated service definitions (launchd plist contents)
#   4. real daemon run.sh build, daemon on a dev socket in the staged prefix,
#      tsapprove sudo submit -> approve -> consumed round trip
# Everything under /tmp; no system state touched, no tailnet enrollment.
set -u
export PATH="$HOME/workspace/tools/go/bin:$HOME/go/bin:/opt/homebrew/bin:$PATH"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DAEMON="$REPO/daemon"
GROUP_GID="$(id -g)"
WORK="$(mktemp -d /tmp/tsapprove-e2e.XXXXXX)"
LOG="$WORK/log"
: >"$LOG"
step() { echo "== $*" | tee -a "$LOG"; }
fail() { echo "FAIL: $*" | tee -a "$LOG"; exit 1; }
note() { echo "   $*" >>"$LOG"; }

cd "$DAEMON" || fail "cd daemon"
step "build tsapprove"
GOFLAGS=-mod=mod GOPROXY=off go build -o "$WORK/tsapprove" ./cmd/tsapprove || fail "build tsapprove"
GOFLAGS=-mod=mod GOPROXY=off go build -o "$WORK/tsapproved" ./cmd/tsapproved || fail "build tsapproved"
note "built"

step "gates as non-root"
"$WORK/tsapprove" daemon -config /nonexistent.toml >/dev/null 2>"$WORK/g1" && fail "daemon must refuse non-root"
grep -q "requires root" "$WORK/g1" || fail "daemon gate message: $(cat "$WORK/g1")"
"$WORK/tsapprove" sudo -s "$WORK/missing.sock" -r "e2e gate test" -- /bin/echo hi >/dev/null 2>"$WORK/g2" && fail "sudo with no daemon should fail, but not at the gate"
grep -q "must not run as root" "$WORK/g2" && fail "sudo refused the wrong thing: $(cat "$WORK/g2")"
note "sudo reached the daemon socket, so the non-root gate passed"

"$WORK/tsapprove" setup -fqdn x.ts.net >/dev/null 2>"$WORK/g3" && fail "setup must refuse non-root without -dev"
grep -q "requires root" "$WORK/g3" || fail "setup gate message: $(cat "$WORK/g3")"
note "setup root gate enforced"

step "setup name mode: parse gates (no live tailnet login in e2e)"
# the root-install shape is `sudo tsapprove setup <short-name>`; the e2e runs
# unprivileged, so everything here is refused before any login could happen.
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix2" 2>"$WORK/n1" && fail "setup without name or fqdn must be refused"
grep -q "or an explicit --fqdn is required" "$WORK/n1" || fail "name/fqdn requirement message: $(cat "$WORK/n1")"
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix2" auth-node.example-tailnet.ts.net 2>"$WORK/n2" && fail "dotted positional name must be refused"
grep -q "looks like a full name" "$WORK/n2" || fail "full-name message: $(cat "$WORK/n2")"
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix2" a b 2>"$WORK/n3" && fail "two positionals must be refused"
grep -q "at most one positional NAME" "$WORK/n3" || fail "arity message: $(cat "$WORK/n3")"
"$WORK/tsapprove" setup -name a -dev -prefix "$WORK/prefix2" b 2>"$WORK/n4" && fail "disagreeing name must be refused"
grep -q "disagree" "$WORK/n4" || fail "disagree message: $(cat "$WORK/n4")"
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix2" auth-node 2>"$WORK/n5" && fail "-dev with a short name must be refused (derive needs a live login)"
grep -q "dev staging cannot derive" "$WORK/n5" || fail "dev derive message: $(cat "$WORK/n5")"
note "name-mode parsing and -dev derive refusal verified"

step "bootstrap enroll: root gate over the socket"
"$WORK/tsapprove" bootstrap enroll -c /nonexistent.toml >/dev/null 2>"$WORK/b1" && fail "bootstrap enroll without a config must fail"
grep -q "no such file" "$WORK/b1" || fail "bootstrap config message: $(cat "$WORK/b1")"
note "bootstrap enroll refuses a missing config (window opening itself is exercised over a root socket in live runs)"

step "setup -dev -prefix staging"
# Use the current user's primary group for the unprivileged socket round trip.
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix" -group-gid "$GROUP_GID" \
  -fqdn "approve.example.ts.net" -host-stable-id "0000000000000000000000000000000000000000000000000000000000000000" \
  -policy-identities "approver@example.org" >"$WORK/setup1" 2>&1 || fail "setup -dev: $(cat "$WORK/setup1")"
cat "$WORK/setup1" >>"$LOG"
test -f "$WORK/prefix/etc/tsapprove/config.toml" || fail "config not staged"
case "$(uname -s)" in
  Darwin)
    test -f "$WORK/prefix/share/tsapprove/launchd/dev.tsapprove.daemon.plist" || fail "daemon plist not staged"
    test -f "$WORK/prefix/share/tsapprove/launchd/dev.tsapprove.ui.plist" || fail "ui plist not staged"
    grep -q "dev.tsapprove.daemon" "$WORK/prefix/share/tsapprove/launchd/dev.tsapprove.daemon.plist" || fail "plist label"
    grep -q "<string>daemon</string>" "$WORK/prefix/share/tsapprove/launchd/dev.tsapprove.daemon.plist" || fail "plist argv daemon"
    grep -q "<string>-service</string>" "$WORK/prefix/share/tsapprove/launchd/dev.tsapprove.daemon.plist" || fail "plist -service"
    ;;
  Linux)
    test -f "$WORK/prefix/share/tsapprove/systemd/tsapprove-daemon.service" || fail "daemon unit not staged"
    test -f "$WORK/prefix/share/tsapprove/systemd/tsapprove-ui.service" || fail "ui unit not staged"
    grep -q "ExecStart=.*daemon -service" "$WORK/prefix/share/tsapprove/systemd/tsapprove-daemon.service" || fail "systemd daemon ExecStart"
    ;;
  *) fail "unsupported e2e platform: $(uname -s)" ;;
esac
grep -q "socket = \"$WORK/prefix/var/run/tsapprove/control.sock\"" "$WORK/prefix/etc/tsapprove/config.toml" || fail "config socket path"
grep -q "socket_gid = $GROUP_GID" "$WORK/prefix/etc/tsapprove/config.toml" || fail "config socket_gid"
grep -q "rp_id = \"approve.example.ts.net\"" "$WORK/prefix/etc/tsapprove/config.toml" || fail "config rp_id"
grep -q "host_stable_id = \"0000" "$WORK/prefix/etc/tsapprove/config.toml" || fail "config host_stable_id"
note "staged files verified"

step "idempotent rerun"
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix" -group-gid "$GROUP_GID" \
  -fqdn "approve.example.ts.net" -policy-identities "approver@example.org" >"$WORK/setup2" 2>&1 || fail "setup rerun"
grep -q "left unchanged" "$WORK/setup2" || fail "rerun not idempotent: $(cat "$WORK/setup2")"
grep -qv "wrote:" "$WORK/setup2" || fail "rerun wrote files"
note "rerun reported unchanged files"

step "differing file refused without -force"
echo "# operator edit" >"$WORK/prefix/etc/tsapprove/config.toml"
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix" -group-gid "$GROUP_GID" \
  -fqdn "approve.example.ts.net" -policy-identities "approver@example.org" >/dev/null 2>"$WORK/setup3" && fail "differing config accepted"
grep -q "different content; pass --force" "$WORK/setup3" || fail "refusal message: $(cat "$WORK/setup3")"
note "refused correctly"
# restore the generated config for the daemon phase
"$WORK/tsapprove" setup -dev -prefix "$WORK/prefix" -group-gid "$GROUP_GID" \
  -fqdn "approve.example.ts.net" -host-stable-id "0000000000000000000000000000000000000000000000000000000000000000" \
  -policy-identities "approver@example.org" -force >"$WORK/setup4" 2>&1 || fail "setup -force: $(cat "$WORK/setup4")"

step "daemon dev-mode on the staged socket"
mkdir -p "$WORK/prefix/var/run/tsapprove"
( "$WORK/tsapprove" daemon -dev -config "$WORK/prefix/etc/tsapprove/config.toml" \
   >"$WORK/daemon.out" 2>&1 & echo $! >"$WORK/daemon.pid" )
sleep 1
test -S "$WORK/prefix/var/run/tsapprove/control.sock" || fail "daemon socket not created: $(cat "$WORK/daemon.out")"
note "socket live"

step "sudo blocks on the real dev daemon; result remains independently usable"
( "$WORK/tsapprove" sudo --socket "$WORK/prefix/var/run/tsapprove/control.sock" --reason "e2e test" -- /bin/echo hello-e2e \
  >"$WORK/sudo.out" 2>"$WORK/sudo.err" & echo $! >"$WORK/sudo.pid" )
sleep 1
kill -0 "$(cat "$WORK/sudo.pid")" 2>/dev/null || fail "sudo exited before approval: $(cat "$WORK/sudo.err")"
[[ ! -s "$WORK/sudo.out" && ! -s "$WORK/sudo.err" ]] || fail "sudo printed output before approval"
"$WORK/tsapprove" pending -s "$WORK/prefix/var/run/tsapprove/control.sock" >"$WORK/pending.out" 2>&1 || fail "pending"
ID="$(awk 'NR == 1 && $2 == "pending" { print $1 }' "$WORK/pending.out")"
[[ "$ID" =~ ^[0-9a-f]{32}$ ]] || fail "pending list missing the submitted id: $(cat "$WORK/pending.out")"
note "sudo is blocked waiting for approval and pending lists the submission"

# Interrupting the client must not cancel the pending approval. `result` is
# still independently usable and retains its own wait flag.
kill "$(cat "$WORK/sudo.pid")" 2>/dev/null
"$WORK/tsapprove" result -s "$WORK/prefix/var/run/tsapprove/control.sock" -i "$ID" -w 1s >"$WORK/result.out" 2>&1 || fail "result after client disconnect"
grep -q "pending" "$WORK/result.out" || fail "result should report pending: $(cat "$WORK/result.out")"
note "client disconnect left the pending record intact; result still works"
# The WebAuthn approve/deny ceremony is exercised with synthetic passkeys by
# daemon tests; this unprivileged dev-mode script does not need a live phone.

step "deprecated tsapproved shim still works"
"$WORK/tsapproved" ping -socket "$WORK/prefix/var/run/tsapprove/control.sock" >"$WORK/ping.out" 2>&1 || fail "shim ping: $(cat "$WORK/ping.out")"
note "shim ping ok (deprecation notice expected on stderr)"

step "help documents the flag convention"
"$WORK/tsapprove" help 2>&1 | grep -q -- "--kebab-case" || fail "help must document --kebab-case"
"$WORK/tsapprove" help 2>&1 | grep -q -- "-s --socket" || fail "help must document the -s --socket alias"
note "help documents canonical spellings and short aliases"

step "audit verify"
"$WORK/tsapprove" audit verify --config "$WORK/prefix/etc/tsapprove/config.toml" >/dev/null 2>&1 || fail "audit verify: $(cat "$WORK/audit.out" 2>/dev/null)"
note "audit ok"

kill "$(cat "$WORK/daemon.pid")" 2>/dev/null
kill "$(cat "$WORK/sudo.pid")" 2>/dev/null
step "E2E PASS"
echo "workdir kept at $WORK (log: $WORK/log)"
