#!/usr/bin/env bash
# Local release build producing the same layout and checksum files as CI
# (.github/workflows/ci-release.yml, release-build job), so a local build can
# be diffed against a published one:
#
#   dist/tsapprove_<version>_<GOOS>_<GOARCH>.tar.gz
#   dist/tsapprove_<version>_<GOOS>_<GOARCH>.tar.gz.sha256   (archive line)
#   dist/tsapprove_<version>_<GOOS>_<GOARCH>.bin.sums        (per-binary lines,
#                                                            paths prefixed
#                                                            with the archive dir)
#
# Provenance (TSA-17) is stamped into tsapprove/internal/buildinfo via
# -ldflags -X: version, commit (git HEAD), dirty (working tree state), date
# (SOURCE_DATE_EPOCH when set, else the HEAD commit time, UTC RFC 3339) and
# build host. -trimpath plus the epoch-derived date keep local builds
# reproducible modulo the build-host stamp and toolchain.
#
# Usage: scripts/build-release.sh [output-dir]        (default: dist/)
# Env:   VERSION          release version/tag (default: git describe --tags)
#        GOOS, GOARCH     target platform (default: go env)
#        SOURCE_DATE_EPOCH  seconds since epoch for the stamped date
set -euo pipefail
export PATH="/Users/ryanwooden/workspace/tools/go/bin:$HOME/go/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
export COPYFILE_DISABLE=1   # macOS tar: no AppleDouble/xattr sidecars in the archive

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$REPO/dist}"
mkdir -p "$OUT"

command -v git >/dev/null 2>&1 || { echo "build-release: git is required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "build-release: go is required" >&2; exit 1; }

VERSION="${VERSION:-$(git -C "$REPO" describe --tags --always 2>/dev/null || echo dev)}"
COMMIT="$(git -C "$REPO" rev-parse HEAD)"
if [ -n "$(git -C "$REPO" status --porcelain)" ]; then DIRTY=true; else DIRTY=false; fi
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" show -s --format=%ct "$COMMIT")}"
if date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then
  DATE="$(date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ)"          # GNU date (Linux CI)
else
  DATE="$(date -u -r "$EPOCH" +%Y-%m-%dT%H:%M:%SZ)"           # BSD date (macOS)
fi
HOST_NAME="$(hostname)"
GOOS="${GOOS:-$(go env GOOS)}"
GOARCH="${GOARCH:-$(go env GOARCH)}"

sha256_of() {  # sha256_of <file> -> "<hash>  <name>" (basename only)
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "$1")" && sha256sum "$(basename "$1")")
  else
    (cd "$(dirname "$1")" && shasum -a 256 "$(basename "$1")")
  fi
}

LDFLAGS="-X tsapprove/internal/buildinfo.Version=${VERSION} \
-X tsapprove/internal/buildinfo.Commit=${COMMIT} \
-X tsapprove/internal/buildinfo.Dirty=${DIRTY} \
-X tsapprove/internal/buildinfo.Date=${DATE} \
-X tsapprove/internal/buildinfo.BuildHost=${HOST_NAME}"

archive="tsapprove_${VERSION}_${GOOS}_${GOARCH}"
mkdir -p "$OUT/$archive"
for binary in tsapprove tsapproved; do
  (cd "$REPO/daemon" && GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags="$LDFLAGS" -o "$OUT/$archive/$binary" "./cmd/$binary")
done
(cd "$REPO/ui" && GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags="$LDFLAGS" -o "$OUT/$archive/tsapprove-ui" ./cmd/tsapprove-ui)
cp "$REPO/THIRD_PARTY_NOTICES.md" "$OUT/$archive/"
cp -R "$REPO/THIRD_PARTY_LICENSES" "$OUT/$archive/"
tar -C "$OUT" -czf "$OUT/$archive.tar.gz" "$archive"

sha256_of "$OUT/$archive.tar.gz" > "$OUT/$archive.tar.gz.sha256"
: > "$OUT/$archive.bin.sums"
for binary in tsapprove tsapproved tsapprove-ui; do
  line="$(sha256_of "$OUT/$archive/$binary")"
  printf '%s  %s/%s\n' "${line%% *}" "$archive" "$binary" >> "$OUT/$archive.bin.sums"
done

echo "built $OUT/$archive.tar.gz"
echo "version=$VERSION commit=$COMMIT dirty=$DIRTY date=$DATE host=$HOST_NAME goos=$GOOS goarch=$GOARCH"
cat "$OUT/$archive.tar.gz.sha256" "$OUT/$archive.bin.sums"
