#!/usr/bin/env bash
# Root e2e for tsapprove: exercises the paths GitHub's unprivileged test job
# cannot reach, from inside a root container (CI job `root-e2e`, or
#   docker run --rm -it -v "$PWD":/repo -w /repo golang:1.27.5-bookworm \
#     bash scripts/root-e2e.sh
# ).
#
# Must run as real root (uid 0) on Linux. What it covers:
#   1. privilege gates as the wrong user (non-root daemon, root ui)
#   2. real-root `setup` prefix staging (no -dev): root-owned 0600 config,
#      real group resolution, idempotent rerun
#   3. TSA-13 refusals under a real root daemon: config owned by a non-root
#      uid, group-readable config, symlinked config, non-root-owned state
#      dir, symlinked socket dir
#   4. a real root daemon (no -dev, no -service) on a root:gid 0660 socket
#      in a 0750 socket dir; synthetic-passkey enroll/approve over the
#      socket; an approved command (/usr/bin/id -u) executed for real as
#      root through `tsapprove sudo`; deny path; audit verify
#   5. TSA-02: non-root-writable executable warning in the pending record,
#      and refusal to execute after the approved file is replaced on disk
#   6. `systemd-analyze verify` on the generated units, the TSA-16 golden
#      units, and the checked-in packaging units
#
# What it deliberately does NOT cover: a system install (setup --apply
# against /etc + systemctl enable --now needs systemd as PID 1, which a CI
# container is not), the interactive Tailscale login and the UI renderer
# (live tailnet), and -service launch verification (needs a real service
# manager). Everything runs offline against the staged prefix under /tmp
# (plus /usr/local/bin/tsapprove and /golden-prefix symlinks for the unit
# checks); no tailnet enrollment happens.
set -u
export PATH="/usr/local/go/bin:$HOME/go/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DAEMON="$REPO/daemon"
GROUP="tsapprove"
GROUP_GID="4211"
UI_USER="tsapprove-ui"
REQUESTER="requester"
FQDN="approve.example.ts.net"
HOST_STABLE_ID="0000000000000000000000000000000000000000000000000000000000000000"
IDENTITY="approver@example.org"
DEVICE="roote2e-device"
WORK="$(mktemp -d /tmp/tsapprove-root-e2e.XXXXXX)"
PREFIX="$WORK/prefix"
BIN="$WORK/bin"
# In the CI container git's VCS stamping fails on the runner-mounted checkout
# ("error obtaining VCS status: exit status 128" — ownership check); this e2e
# does not depend on stamped VCS info, so drop it rather than fight git there.
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"
SOCK="$PREFIX/var/run/tsapprove/control.sock"
CFG="$PREFIX/etc/tsapprove/config.toml"
STATE="$BIN/helper-state.json"
KNOWN_IDS="$WORK/known.ids"
DAEMON_PID=""
SUDO_PID=""
mkdir -p "$BIN"
: >"$KNOWN_IDS"
# mktemp creates $WORK 700 root-only; the unprivileged requester user must
# traverse into it and execute the binaries, so open those two dirs.
chmod 755 "$WORK" "$BIN"
step() { echo "== $*"; }
fail() { echo "FAIL: $*"; exit 1; }
note() { echo "   $*"; }

cleanup() {
  if [ -n "$SUDO_PID" ]; then kill "$SUDO_PID" 2>/dev/null; fi
  if [ -n "$DAEMON_PID" ]; then kill "$DAEMON_PID" 2>/dev/null; fi
}
trap cleanup EXIT

step "preconditions: real root on Linux"
[ "$(id -u)" = "0" ] || fail "must run as real root (uid 0); got uid $(id -u) — run inside the root container (see header)"
[ "$(uname -s)" = "Linux" ] || fail "Linux required, got $(uname -s)"
command -v go >/dev/null || fail "go not on PATH"
note "uid=$(id -u) go=$(go version)"

step "packages (systemd-analyze) and verified kernel (coregen)"
if ! command -v systemd-analyze >/dev/null || [ ! -d "$DAEMON/internal/coregen" ]; then
  note "installing systemd/unzip/curl via apt (container only)"
  apt-get update -qq || fail "apt-get update"
  # libicu72: .NET (Dafny's runtime) hard-fails without an ICU package in
  # the slim bookworm image ("Couldn't find a valid ICU package installed").
  apt-get install -y -qq --no-install-recommends systemd unzip curl ca-certificates libicu72 >/dev/null || fail "apt-get install"
fi
if [ ! -d "$DAEMON/internal/coregen" ]; then
  # Fresh CI checkout: the Dafny-generated kernel is gitignored, so generate
  # it exactly like the other jobs (daemon/run.sh --build-only). Installing
  # the pinned Dafny 4.11.0 + .NET 8 + goimports here, in-container, mirrors
  # the setup-dotnet/dafny/goimports steps of the test and verify jobs.
  # (Dafny's Go backend shells out to goimports to fix generated imports.)
  export PATH="/usr/share/dotnet:$PATH"
  if ! command -v dafny >/dev/null; then
    note "installing pinned Dafny 4.11.0"
    curl --fail --location --retry 3 \
      "https://github.com/dafny-lang/dafny/releases/download/v4.11.0/dafny-4.11.0-x64-ubuntu-22.04.zip" \
      --output "$WORK/dafny.zip" || fail "download dafny"
    unzip -q "$WORK/dafny.zip" -d /opt/dafny || fail "unzip dafny"
    # The zip carries a top-level dafny/ directory; the binary is inside it.
    ln -sf /opt/dafny/dafny/dafny /usr/local/bin/dafny
  fi
  if ! command -v dotnet >/dev/null; then
    note "installing .NET 8 (channel 8.0, as setup-dotnet 8.0.x in other jobs)"
    curl --fail --location --retry 3 "https://dot.net/v1/dotnet-install.sh" --output "$WORK/dotnet-install.sh" || fail "download dotnet-install"
    bash "$WORK/dotnet-install.sh" --channel 8.0 --install-dir /usr/share/dotnet >/dev/null || fail "install dotnet"
  fi
  if ! command -v goimports >/dev/null; then
    note "installing pinned goimports"
    go install golang.org/x/tools/cmd/goimports@v0.52.0 || fail "install goimports"
  fi
  bash "$DAEMON/run.sh" --build-only || fail "generate verified kernel (daemon/run.sh --build-only)"
fi
command -v systemd-analyze >/dev/null || fail "systemd-analyze still missing after apt install"

step "build tsapprove, tsapproved, and the root-e2e helper"
(cd "$DAEMON" && go build -o "$BIN/tsapprove" ./cmd/tsapprove) || fail "build tsapprove"
(cd "$DAEMON" && go build -o "$BIN/tsapproved" ./cmd/tsapproved) || fail "build tsapproved"
(cd "$DAEMON" && go build -o "$BIN/helper" ./cmd/tsapprove-root-e2e-helper) || fail "build helper"
note "built into $BIN"

step "accounts: tsapprove group, tsapprove-ui service user, requester"
getent group "$GROUP" >/dev/null || groupadd --gid "$GROUP_GID" "$GROUP" || fail "groupadd $GROUP"
[ "$(getent group "$GROUP" | cut -d: -f3)" = "$GROUP_GID" ] || fail "group $GROUP has wrong gid (want $GROUP_GID)"
id "$UI_USER" >/dev/null 2>&1 || useradd --system --no-create-home --gid "$GROUP" --shell /usr/sbin/nologin "$UI_USER" || fail "useradd $UI_USER"
id "$REQUESTER" >/dev/null 2>&1 || useradd --create-home --gid "$GROUP" --shell /bin/bash "$REQUESTER" || fail "useradd $REQUESTER"
# requester submits over the 0660 root:tsapprove socket: group membership is
# the real admission path here (peer uid 0 for the helper, group for sudo).
id "$REQUESTER" | grep -qw "$GROUP" || fail "$REQUESTER not in $GROUP"
REQ_UID="$(id -u "$REQUESTER")"
note "group=$GROUP/$GROUP_GID ui=$UI_USER requester=$REQUESTER/$REQ_UID"

step "gates as the wrong user"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" daemon -config "$CFG" >"$WORK/gate1.out" 2>&1 && fail "non-root daemon without -dev must refuse"
grep -q "requires root" "$WORK/gate1.out" || fail "daemon gate message: $(cat "$WORK/gate1.out")"
note "non-root daemon refused before config load"
"$BIN/tsapprove" ui >"$WORK/gate2.out" 2>&1 && fail "root ui must refuse"
grep -q "must not run as root" "$WORK/gate2.out" || fail "ui gate message: $(cat "$WORK/gate2.out")"
note "root ui refused"

step "real-root setup staging (no -dev, no --apply, root-owned prefix)"
mkdir -p "$PREFIX/bin"
cp "$BIN/tsapprove" "$PREFIX/bin/tsapprove"
"$BIN/tsapprove" setup -prefix "$PREFIX" -bin "$PREFIX/bin/tsapprove" \
  -fqdn "$FQDN" -host-stable-id "$HOST_STABLE_ID" -policy-identities "$IDENTITY" >"$WORK/setup1.out" 2>&1 || fail "root setup staging: $(cat "$WORK/setup1.out")"
grep -q "warning: -dev" "$WORK/setup1.out" && fail "staging ran in -dev mode unexpectedly"
test -f "$CFG" || fail "config not staged"
CFG_STAT="$(stat -c '%u %a' "$CFG")"
[ "$CFG_STAT" = "0 600" ] || fail "config owner/mode = $CFG_STAT, want '0 600'"
grep -q "^socket_gid = $GROUP_GID$" "$CFG" || fail "config socket_gid: $(grep socket_gid "$CFG")"
grep -q "^ui_uid = $(id -u "$UI_USER")$" "$CFG" || fail "config ui_uid is not $UI_USER's: $(grep ui_uid "$CFG")"
test -f "$PREFIX/share/tsapprove/systemd/tsapprove-daemon.service" || fail "daemon unit not staged"
test -f "$PREFIX/share/tsapprove/systemd/tsapprove-ui.service" || fail "ui unit not staged"
note "config root:0600, socket_gid=$GROUP_GID, units staged"
"$BIN/tsapprove" setup -prefix "$PREFIX" -bin "$PREFIX/bin/tsapprove" \
  -fqdn "$FQDN" -host-stable-id "$HOST_STABLE_ID" -policy-identities "$IDENTITY" >"$WORK/setup2.out" 2>&1 || fail "root setup rerun"
grep -q "left unchanged" "$WORK/setup2.out" || fail "root setup rerun not idempotent: $(cat "$WORK/setup2.out")"
note "rerun idempotent"
# Setup's os.MkdirAll gives created PARENTS the leaf's 0700 mode, so a fresh
# prefix has $PREFIX/var and $PREFIX/var/run root:root 0700 — the UI/requester
# could never traverse to the socket. On a system install /var/run pre-exists
# at 0755, so mirror that here. (Setup creating 0700 parents in prefix mode is
# a wart; tracked for follow-up.)
chmod 755 "$PREFIX/var" "$PREFIX/var/run"

step "TSA-13 refusals under real root (daemon must not start)"
expect_refusal() {
  # $1 name, $2 config, $3 stderr pattern
  timeout 15 "$BIN/tsapprove" daemon -config "$2" >"$WORK/bad-$1.out" 2>&1
  rc=$?
  [ "$rc" != "0" ] || fail "bad config ($1) was accepted"
  [ "$rc" != "124" ] || fail "bad config ($1) started a daemon (timeout): $(cat "$WORK/bad-$1.out")"
  grep -q "$3" "$WORK/bad-$1.out" || fail "bad config ($1) refusal mismatch (want /$3/): $(cat "$WORK/bad-$1.out")"
  note "refused $1: $(grep -o "$3" "$WORK/bad-$1.out" | head -1)"
}
# (a) config owned by a non-root uid, even at 0600 — the case the unit test
# must skip when it runs as root (paths_test.go).
cp "$CFG" "$WORK/bad-owner.toml"; chown "$REQ_UID" "$WORK/bad-owner.toml"; chmod 600 "$WORK/bad-owner.toml"
expect_refusal "owner" "$WORK/bad-owner.toml" "want root-owned 0600"
# (b) root-owned but group-readable config.
cp "$CFG" "$WORK/bad-mode.toml"; chmod 640 "$WORK/bad-mode.toml"
expect_refusal "mode" "$WORK/bad-mode.toml" "accessible by group/other"
# (c) symlinked config (O_NOFOLLOW).
ln -s "$CFG" "$WORK/bad-link.toml"
expect_refusal "symlink" "$WORK/bad-link.toml" "symbolic links"
# (d) state dir owned by a non-root user.
mkdir -p "$WORK/badstate"; chown "$REQ_UID" "$WORK/badstate"; chmod 700 "$WORK/badstate"
cp "$CFG" "$WORK/bad-state.toml"
sed -i \
  -e "s|^state_dir =.*|state_dir = \"$WORK/badstate\"|" \
  -e "s|^audit_log =.*|audit_log = \"$WORK/badstate/audit.log\"|" \
  -e "s|^creds_file =.*|creds_file = \"$WORK/badstate/creds.json\"|" \
  "$WORK/bad-state.toml"
expect_refusal "statedir" "$WORK/bad-state.toml" "owned by uid"
# (e) socket directory is a symlink.
mkdir -p "$WORK/badrealrun"
ln -s "$WORK/badrealrun" "$WORK/badlinkrun"
cp "$CFG" "$WORK/bad-sock.toml"
sed -i "s|^socket =.*|socket = \"$WORK/badlinkrun/control.sock\"|" "$WORK/bad-sock.toml"
expect_refusal "socklink" "$WORK/bad-sock.toml" "socket directory .* is a symlink"

step "real root daemon (no -dev, no -service) on the staged socket"
"$BIN/tsapprove" daemon -config "$CFG" >"$WORK/daemon.out" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon exited at startup: $(cat "$WORK/daemon.out")"
  sleep 0.2
done
test -S "$SOCK" || fail "daemon socket not created: $(cat "$WORK/daemon.out")"
SOCK_STAT="$(stat -c '%u %g %a' "$SOCK")"
[ "$SOCK_STAT" = "0 $GROUP_GID 660" ] || fail "socket owner/mode = $SOCK_STAT, want '0 $GROUP_GID 660'"
DIR_STAT="$(stat -c '%u %g %a' "$PREFIX/var/run/tsapprove")"
[ "$DIR_STAT" = "0 $GROUP_GID 750" ] || fail "socket dir owner/mode = $DIR_STAT, want '0 $GROUP_GID 750'"
"$BIN/tsapprove" ping -s "$SOCK" >/dev/null 2>&1 || fail "ping as root"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" ping -s "$SOCK" >/dev/null 2>&1 || fail "ping as requester (socket group admission)"
note "socket root:$GROUP 0660 in 0750 dir; ping as root and as requester"

pending_ids() { "$BIN/helper" pending -socket "$SOCK" 2>/dev/null | grep -oE '"id":"[0-9a-f]{32}"' | cut -d'"' -f4 || true; }
seed_known_ids() { pending_ids >>"$KNOWN_IDS" || true; }
new_pending_id() {
  # Polls until a pending id appears that is not already known; records it.
  for _ in $(seq 1 50); do
    for cand in $(pending_ids); do
      grep -qx "$cand" "$KNOWN_IDS" || { echo "$cand" >>"$KNOWN_IDS"; echo "$cand"; return 0; }
    done
    sleep 0.2
  done
  return 1
}
wait_sudo() {
  # $1 pid, $2 description; ~15s budget, then fail instead of hanging CI.
  for _ in $(seq 1 75); do
    kill -0 "$1" 2>/dev/null || break
    sleep 0.2
  done
  kill -0 "$1" 2>/dev/null && fail "$2: sudo client did not finish"
  wait "$1"; return $?
}

step "enroll synthetic approver through the root socket peer"
"$BIN/helper" enroll -socket "$SOCK" -identity "$IDENTITY" -device "$DEVICE" \
  -state "$STATE" -rp-id "$FQDN" >"$WORK/enroll.out" 2>&1 || fail "helper enroll: $(cat "$WORK/enroll.out")"
cat "$WORK/enroll.out"
[ "$(stat -c '%a' "$STATE")" = "600" ] || fail "helper state mode = $(stat -c '%a' "$STATE"), want 600"
seed_known_ids

step "approved execution: requester submits, helper approves, daemon execs as root"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" sudo -s "$SOCK" -r "root-e2e approved exec" \
  --cwd /tmp -- /usr/bin/id -u >"$WORK/happy.out" 2>"$WORK/happy.err" &
SUDO_PID=$!
ID="$(new_pending_id)" || fail "no new pending id for happy path"
"$BIN/helper" approve -socket "$SOCK" -id "$ID" -identity "$IDENTITY" -device "$DEVICE" \
  -state "$STATE" -rp-id "$FQDN" >"$WORK/approve.out" 2>&1 || fail "helper approve: $(cat "$WORK/approve.out")"
wait_sudo "$SUDO_PID" "happy path" || fail "sudo exit nonzero: $(cat "$WORK/happy.err")"
SUDO_PID=""
grep -qx "0" "$WORK/happy.out" || fail "approved command output = $(cat "$WORK/happy.out"), want '0' from id -u (executed as root)"
"$BIN/tsapprove" result -s "$SOCK" -i "$ID" -w 1s >"$WORK/happy-result.out" 2>&1 || fail "result happy: $(cat "$WORK/happy-result.out")"
grep -q "exit: 0" "$WORK/happy-result.out" || fail "happy result: $(cat "$WORK/happy-result.out")"
grep -q '"event":"execute".*"decision":"executed"' "$PREFIX/var/lib/tsapprove/audit.log" || fail "audit log missing executed entry"
note "executed as uid 0, audit recorded the execution"

step "deny path"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" sudo -s "$SOCK" -r "root-e2e deny" \
  --cwd /tmp -- /bin/echo should-not-run >"$WORK/deny.out" 2>"$WORK/deny.err" &
SUDO_PID=$!
ID="$(new_pending_id)" || fail "no new pending id for deny path"
"$BIN/helper" deny -socket "$SOCK" -id "$ID" -identity "$IDENTITY" -device "$DEVICE" >"$WORK/deny-helper.out" 2>&1 || fail "helper deny: $(cat "$WORK/deny-helper.out")"
wait_sudo "$SUDO_PID" "deny path" && fail "denied sudo must exit nonzero"
SUDO_PID=""
grep -q "should-not-run" "$WORK/deny.out" && fail "denied command ran"
"$BIN/tsapprove" result -s "$SOCK" -i "$ID" -w 1s >"$WORK/deny-result.out" 2>&1 || fail "result deny"
grep -q "status: denied" "$WORK/deny-result.out" || fail "deny result: $(cat "$WORK/deny-result.out")"
note "denied, command never ran"

step "TSA-02: non-root-writable executable warning"
mkdir -p "$WORK/userbin"
printf '#!/bin/sh\necho user-tool-ran\n' >"$WORK/userbin/tool"
chown -R "$REQ_UID" "$WORK/userbin"
chmod 755 "$WORK/userbin/tool"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" submit -s "$SOCK" -r "root-e2e tsa02 warning" \
  --cwd /tmp -- "$WORK/userbin/tool" >"$WORK/submit-warn.out" 2>&1 || fail "submit user tool: $(cat "$WORK/submit-warn.out")"
ID="$(sed -n 's/^id: //p' "$WORK/submit-warn.out")"
echo "$ID" >>"$KNOWN_IDS"
"$BIN/helper" pending -socket "$SOCK" >"$WORK/pending-warn.json" 2>&1 || fail "helper pending"
grep -q '"root_only_writable":false' "$WORK/pending-warn.json" || fail "pending lacks root_only_writable:false"
grep -q "not writable by root only" "$WORK/pending-warn.json" || fail "pending lacks the TSA-02 warning text"
"$BIN/helper" deny -socket "$SOCK" -id "$ID" -identity "$IDENTITY" -device "$DEVICE" >/dev/null 2>&1 || fail "cleanup deny of warning record"
note "warning present for requester-owned executable"

step "TSA-02: refusal after the approved file is replaced on disk"
# A genuinely root-only executable (root-owned file in root-owned dirs), so
# the refusal below is the identity check, not the warning path.
ROOTTOOL="/usr/local/bin/tsapprove-root-e2e-tool"
printf '#!/bin/sh\necho ORIGINAL-MARKER\n' >"$ROOTTOOL"
chmod 755 "$ROOTTOOL"
runuser -u "$REQUESTER" -- "$BIN/tsapprove" submit -s "$SOCK" -r "root-e2e tsa02 replacement" \
  --cwd /tmp -- "$ROOTTOOL" >"$WORK/submit-repl.out" 2>&1 || fail "submit root tool: $(cat "$WORK/submit-repl.out")"
ID="$(sed -n 's/^id: //p' "$WORK/submit-repl.out")"
echo "$ID" >>"$KNOWN_IDS"
printf '#!/bin/sh\necho REPLACED-MARKER\n' >"$ROOTTOOL.new"
chmod 755 "$ROOTTOOL.new"
mv "$ROOTTOOL.new" "$ROOTTOOL"
"$BIN/helper" approve -socket "$SOCK" -id "$ID" -identity "$IDENTITY" -device "$DEVICE" \
  -state "$STATE" -rp-id "$FQDN" >"$WORK/approve-repl.out" 2>&1 || fail "helper approve (replacement): $(cat "$WORK/approve-repl.out")"
"$BIN/tsapprove" result -s "$SOCK" -i "$ID" -w 5s >"$WORK/repl-result.out" 2>&1 || fail "result replacement"
grep -q "exit: -1" "$WORK/repl-result.out" || fail "replacement result (want exit -1): $(cat "$WORK/repl-result.out")"
grep -q "REPLACED-MARKER\|ORIGINAL-MARKER" "$WORK/repl-result.out" && fail "replaced/original command ran: $(cat "$WORK/repl-result.out")"
grep -q '"decision":"exec-failed"' "$PREFIX/var/lib/tsapprove/audit.log" || fail "audit log missing exec-failed refusal"
note "replaced executable refused (exit -1, audit exec-failed), nothing ran"

step "audit verify over the real root audit log"
"$BIN/tsapprove" audit verify --config "$CFG" >"$WORK/audit-verify.out" 2>&1 || fail "audit verify: $(cat "$WORK/audit-verify.out")"
cat "$WORK/audit-verify.out"
note "audit chain verifies"

step "systemd-analyze verify: generated, golden (TSA-16), and packaging units"
# Referenced paths must exist or verify emits correct-but-noisy warnings;
# the container is disposable, so create the layout the units name.
mkdir -p /etc/tsapprove /var/lib/tsapprove /var/run/tsapprove /var/lib/tsapprove-ui /var/log \
  /golden-prefix/bin /golden-prefix/etc/tsapprove \
  /golden-prefix/var/lib/tsapprove /golden-prefix/var/lib/tsapprove-ui /golden-prefix/var/run/tsapprove
cp "$BIN/tsapprove" /usr/local/bin/tsapprove
cp "$BIN/tsapprove" /golden-prefix/bin/tsapprove
for u in \
  "$PREFIX/share/tsapprove/systemd/tsapprove-daemon.service" \
  "$PREFIX/share/tsapprove/systemd/tsapprove-ui.service" \
  "$DAEMON/internal/setup/testdata/daemon-unit-safe.service" \
  "$DAEMON/internal/setup/testdata/daemon-unit-relaxed.service" \
  "$DAEMON/internal/setup/testdata/ui-unit-safe.service" \
  "$DAEMON/internal/setup/testdata/ui-unit-relaxed.service" \
  "$REPO/packaging/systemd/tsapproved.service" \
  "$REPO/packaging/systemd/tsapprove-ui.service"; do
  if ! systemd-analyze verify "$u" >"$WORK/verify.out" 2>&1; then
    fail "systemd-analyze verify failed for $u: $(cat "$WORK/verify.out")"
  fi
  note "verified $u"
done

step "ROOT E2E PASS"
echo "workdir kept at $WORK"
