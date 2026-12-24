# tsapprove core kernel (Dafny → Go)

The verified security kernel of `SPEC.md` §7, properties **P1–P4**. It is pure: no
I/O, no ambient state. `tsapproved` and `tsapprove-ui` call into it; everything
that touches the world lives outside.

| module | property | what it proves |
| --- | --- | --- |
| `Statement.dfy` | P1 | canonical encoding/decoding/rendering of the approval statement; `Encode` injective, `Decode(Encode(s)) == Some(s)`, `Decode` only accepts canonical bytes |
| `State.dfy` | P2, P4 (S1–S5) | `Decide` returns `Execute` only for a valid, unexpired, unused, statement-bound approval from a registered credential bound to the presented identity; `Consume` is idempotent and monotone |
| `Policy.dfy` | P3 | `Authorize(peer, policy)` is total and deny-by-default; self-connections and routed traffic are never admitted |

## Verify

```sh
export PATH="$HOME/workspace/tools/go/bin:$HOME/go/bin:$HOME/workspace/tools/jre/Contents/Home/bin:/opt/homebrew/bin:$PATH"
dafny verify core/Statement.dfy core/State.dfy core/Policy.dfy
```

Observed (Dafny 4.11.0): **132 verified, 0 errors, 0 timeouts**.

`Statement.DecodeEncode` is a long chain of independent steps; it carries
`{:isolate_assertions}` so each step is checked against its predecessors instead of
being discharged in one VC (which does not converge even at a 180 s limit). The
assertions are still fully checked; only the batching changes.

A deliberately mutated `Decide()` should fail verification:
removing the `now > r.expiresAt` guard makes `ExpiredNeverExecutes` unprovable
(observed: 2 errors, 15 verified).

## Go integration and tests

```sh
core/go/run.sh          # generate Go, then go test -race
core/go/run.sh --fuzz   # generate Go, then 20s of FuzzDecode
```

Dafny's Go backend emits GOPATH-style imports (`dafny`, `Statement`, …), so
`run.sh` builds into `core/gen/` (git-ignored) and runs the tests with
`GO111MODULE=off`. It needs `goimports` on `PATH`
(`go install golang.org/x/tools/cmd/goimports@latest`).

Observed (Go 1.27.5, darwin/arm64): all 23 unit tests pass under `-race`;
`FuzzDecode` ran ~6.8M executions in 20 s with no failure. The fuzz property is
"if `Decode` accepts arbitrary bytes, they are canonical (re-encode to the exact
input)" plus "never panic".

## Assumptions

- **Bytes are `seq<nat>`.** The Go boundary only hands the model values 0–255.
  The model treats elements as opaque; `U32`/`GetU32` arithmetic is proved for the
  canonical encodings `Encode` produces. A non-canonical input with an element
  > 255 cannot survive the re-encode check, so it is rejected.
- **Cryptography is abstract.** `Statement.ChallengeInputInjective` proves the
  challenge *preimage* is injective; lifting that to `SHA-256` relies on collision
  resistance, which is in the TCB (`SPEC.md` §10).
- **WebAuthn parsing, `WhoIs`, the Go runtime and the Dafny→Go backend are TCB**
  (`SPEC.md` §1, §10). Nothing here is proved about them.
- `Policy` models the *local* decision over an already-normalised peer; the
  tailnet ACL that decides reachability is enforced by WireGuard, not modelled.
