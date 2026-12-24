#!/usr/bin/env bash
# Build the Dafny kernel to Go and run the Go unit + fuzz tests against it.
#
#   core/go/run.sh          unit tests under -race
#   core/go/run.sh --fuzz   the Decode fuzz target for 20s
#
# The generated Go tree lives in core/gen/ (git-ignored).  Dafny's Go backend
# emits GOPATH-style imports (`dafny`, `Statement`, ...), so the tests are
# copied into the generated GOPATH and run with GO111MODULE=off.
set -euo pipefail

export PATH="$HOME/workspace/tools/go/bin:$HOME/go/bin:/opt/homebrew/bin:$PATH"

here="$(cd "$(dirname "$0")" && pwd)"
core="$(cd "$here/.." && pwd)"
dafny="${DAFNY:-$HOME/workspace/tools/dafny/dafny/dafny}"
gen="$core/gen"

rm -rf "$gen"
mkdir -p "$gen"
"$dafny" build --target:go -o "$gen/tsapprove" \
  "$core/Statement.dfy" "$core/State.dfy" "$core/Policy.dfy"

gopath="$gen/tsapprove-go"
pkg="$gopath/src/tsapprove_test"
mkdir -p "$pkg"
cp "$here"/*_test.go "$pkg/"
cd "$pkg"

if [ "${1:-}" = "--fuzz" ]; then
  GO111MODULE=off GOPATH="$gopath" go test -run=NONE -fuzz=FuzzDecode -fuzztime=20s
else
  GO111MODULE=off GOPATH="$gopath" go test -race -v
fi
