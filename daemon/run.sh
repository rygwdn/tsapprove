#!/usr/bin/env bash
# Build the Dafny-verified kernel into this Go module, then run the daemon's
# tests.  The generated tree is git-ignored (daemon/internal/coregen/); this
# script is the only thing that creates it.
#
#   daemon/run.sh          go vet + go test -race ./...
#   daemon/run.sh --fuzz   the protocol/statement fuzz targets for 20s each
#   daemon/run.sh --trace  model-trace validation with Quint + Apalache
#
# Dafny's Go backend emits GOPATH-style imports (`dafny`, `Statement`, ...).
# After generating, every import is rewritten to its path inside this module
# (tsapprove/internal/coregen/<pkg>) so the daemon stays one ordinary module.
set -euo pipefail

export PATH="$HOME/workspace/tools/go/bin:$HOME/go/bin:$HOME/workspace/tools/jre/Contents/Home/bin:/opt/homebrew/bin:$PATH"

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
dafny="${DAFNY:-$(command -v dafny || printf '%s' "$HOME/workspace/tools/dafny/dafny/dafny")}"
gen="$here/internal/coregen"

rm -rf "$gen"
mkdir -p "$gen"
# Generate from the repo root: dafny build shells out to `go build` in the
# generated GOPATH tree, and if the cwd is inside this module (daemon/go.mod)
# Go runs in module mode and rejects the bare GOPATH imports it emits.
cd "$repo"
"$dafny" build --target:go -o "$gen/tsapprove" \
  "$repo/core/Statement.dfy" "$repo/core/State.dfy" "$repo/core/Policy.dfy"

src="$gen/tsapprove-go/src"
# Flatten the GOPATH layout into the module: internal/coregen/<pkg>.
for p in dafny Statement State Policy System_; do
  mv "$src/$p" "$gen/$p"
done
mv "$src"/*.go "$gen"/
rm -rf "$src"

# Rewrite bare GOPATH imports to module-internal paths.
while IFS= read -r -d '' f; do
  perl -pi -e 's{"(dafny|Statement|State|Policy|System_)"}{"tsapprove/internal/coregen/$1"}g' "$f"
done < <(find "$gen" -name '*.go' -print0)

cd "$here"
if [ "${1:-}" = "--build-only" ]; then
  exit 0
elif [ "${1:-}" = "--fuzz" ]; then
  go test -run=NONE -fuzz=FuzzProtocolLine -fuzztime=20s ./internal/daemon
  go test -run=NONE -fuzz=FuzzStatementFields -fuzztime=20s ./internal/daemon
elif [ "${1:-}" = "--trace" ]; then
  TSAPPROVE_TRACE=1 go test -count=1 -run TestTraceValidatesAgainstModel -v ./internal/daemon
else
  go vet ./internal/core ./internal/daemon ./internal/tracecheck ./cmd/...
  go test -race -count=1 ./...
fi
