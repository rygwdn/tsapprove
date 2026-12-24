#!/usr/bin/env bash
# install.sh — stage tsapprove into a prefix and (optionally) install it.
#
#   ./install.sh --prefix /usr/local            install for real (needs root)
#   ./install.sh --prefix /tmp/stage            stage only; no elevation needed
#
# Staging writes a private tree and runs the daemon's own config validation
# against the staged example (`tsapproved config check`), so a packaging error
# fails here and not at first boot.  Nothing in this script requires sudo when
# --prefix is a directory you own: there is no system change, no service
# registration, no enrollment.
#
# Enrollment stays deferred: no passkey is created, no credential registry is
# seeded, no tsnet node is enrolled, and no service is enabled.
set -euo pipefail

prefix=""
ui_fqdn=""

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)  prefix="$2";  shift 2 ;;
    --ui-fqdn) ui_fqdn="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$prefix" ]; then
  echo "usage: install.sh --prefix <dir> [--ui-fqdn approve.<tailnet>.ts.net]" >&2
  exit 2
fi

repo="$(cd "$(dirname "$0")/.." && pwd)"
stage="$prefix"

# The kernel must be generated before the daemon builds (see ui/README.md).
bash "$repo/daemon/run.sh" >/dev/null

tmp_out="$(mktemp -d)"
trap 'rm -rf "$tmp_out"' EXIT
(cd "$repo/daemon"  && GOBIN="$tmp_out/daemon" go install ./cmd/tsapprove ./cmd/tsapproved)
(cd "$repo/ui"      && GOBIN="$tmp_out/ui"     go install ./cmd/tsapprove-ui)

# ------------------------------------------------------------- staged layout
install -d -m 0755 "$stage/bin"
install -m 0755 "$tmp_out/daemon/tsapprove"       "$stage/bin/tsapprove"
# The deprecated binaries stay available while service definitions and
# scripts migrate to the single tsapprove binary.
install -m 0755 "$tmp_out/daemon/tsapproved"      "$stage/bin/tsapproved" 2>/dev/null || true
install -m 0755 "$tmp_out/ui/tsapprove-ui"        "$stage/bin/tsapprove-ui" 2>/dev/null || true
install -d -m 0755 "$stage/share/doc/tsapprove"
install -m 0644 "$repo/README.md" "$repo/SPEC.md" "$repo/THIRD_PARTY_NOTICES.md" "$stage/share/doc/tsapprove/"
cp -R "$repo/THIRD_PARTY_LICENSES" "$stage/share/doc/tsapprove/"
install -m 0644 "$repo/examples/config.example.toml" "$stage/share/doc/tsapprove/config.example.toml"

case "$(uname -s)" in
  Darwin)
    install -d -m 0755 "$stage/share/tsapprove/launchd"
    install -m 0644 "$repo/packaging/launchd/dev.tsapprove.daemon.plist" \
                    "$stage/share/tsapprove/launchd/dev.tsapprove.daemon.plist"
    install -m 0644 "$repo/packaging/launchd/dev.tsapprove.ui.plist" \
                    "$stage/share/tsapprove/launchd/dev.tsapprove.ui.plist"
    ;;
  Linux)
    install -d -m 0755 "$stage/lib/systemd/system"
    install -m 0644 "$repo/packaging/systemd/tsapproved.service" \
                    "$stage/lib/systemd/system/tsapproved.service"
    install -m 0644 "$repo/packaging/systemd/tsapprove-ui.service" \
                    "$stage/lib/systemd/system/tsapprove-ui.service"
    ;;
esac

# --------------------------------------------------- validate what was staged
# The example config points its paths at the staging prefix, so the daemon's
# own strict parser and validator exercise the real startup checks.
sed "s|@PREFIX@|$stage|g; s|@UI_FQDN@|${ui_fqdn:-approve.example.ts.net}|g" \
  "$repo/examples/config.example.toml" > "$stage/share/doc/tsapprove/config.staged.toml"

"$stage/bin/tsapprove" config check -config "$stage/share/doc/tsapprove/config.staged.toml"

# ------------------------------------------------------------- permissions
# For a real install (root-owned prefix) tighten the runtime files; staging in
# a user-owned prefix keeps the user's ownership and modes as written.
if [ "$(id -u)" = "0" ]; then
  install -d -m 0700 /etc/tsapprove /var/lib/tsapprove /var/run/tsapprove 2>/dev/null || true
  install -m 0600 "$stage/share/doc/tsapprove/config.staged.toml" /etc/tsapprove/config.toml.new
  chown root:wheel /etc/tsapprove/config.toml.new 2>/dev/null || chown root:root /etc/tsapprove/config.toml.new
  chmod 0600 /etc/tsapprove/config.toml.new
  echo "staged /etc/tsapprove/config.toml.new — review it, then move it into place"
fi

echo
echo "staged under $stage:"
find "$stage" -type f -print | sed "s|^|$stage |"
echo
echo "NOT done (by design, enrollment deferred):"
echo "  - no service was registered or started (launchd/systemd units are staged only)"
echo "  - no passkey enrolled, no credential registry created"
echo "  - no tsnet node enrolled; the first ui start needs an auth key or console approval"
