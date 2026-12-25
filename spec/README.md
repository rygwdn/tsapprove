# tsapprove Quint model

`tsapprove.qnt` is the protocol state machine of `SPEC.md` §5, with the
safety invariants S1–S10 encoded as named Quint invariants and checked both
by the randomized simulator (`quint run`) and symbolically by Apalache
(`quint verify`).

## Tooling

Install Quint 0.35.0 and Apalache 0.62.4, then make the Quint executable available on `PATH`. `quint verify` also requires a Java runtime.

`quint run` uses the Rust evaluator (no Java). `quint verify` drives
Apalache 0.62.4, which needs the JRE above. All commands below are run from
the repository root.

## The model

State variables (SPEC §5 plus supporting shadow state):

| variable | meaning |
| --- | --- |
| `records` | `id -> "pending" \| "denied" \| "consumed" \| "expired"` |
| `consumed` | set of ids that were consumed by an approval |
| `now` | logical clock |
| `creds` | registered credential ids |
| `policy` | admitted identities |
| `boundIdentity` | credential id -> identity bound at enrollment |
| `boundDevice` | credential id -> device bound at enrollment (S8/S9 pair) |
| `executed` | ids that reached `execute` |
| `auditLen` | monotone append counter for the audit log |
| `enrollWindowOpen` | enrollment window (§4) |
| `bootstrapOpen` | one-time first-approver bootstrap window (§4.1) |
| `sealed` | durable seal set when bootstrap completes (§4.1) |
| `challengeOf` | id -> statement challenge, fixed at submit |
| `expiresOf` | id -> deadline (`submit` time + `TTL`) |
| `approvedChallenge` | id -> challenge the approval was made over |
| `approvedBy` | id -> credential that approved |
| `approvedDevice` | id -> device the approval was presented from (S9) |
| `approvals` | id -> number of successful approvals |
| `executedAt` | id -> clock at execution |
| `enrolledVia` | credential -> `"<origin>-<window open/closed>"` at enrollment |
| `prevConsumed`, `prevAuditLen` | previous-state snapshot, for monotonicity |

Actions: `submit`, `authorize`, `enroll`, `openEnrollWindow`,
`closeEnrollWindow`, `bootstrapBegin`, `bootstrapRevoke`, `bootstrapClaim`,
`bootstrapEnroll`, `verifyAssertion`, `approve`, `deny`, `expire`, `execute`,
`tick`, and `step`, which nondeterministically picks one. Every action assigns
every variable explicitly, so there is no implicit stuttering. TSA-07 shadow
state (`execRefOf`, `windowOpenedBy`, `bootstrapBy`/`bootstrapKey`/
`bootstrapExpires`, `claimIdentity`/`claimDevice`/`claimKeyOK`/`claimFresh`/
`claimsIssued`, `bootstrapCred`, `verifiedChallenge`, `spawnAudited`,
`liveVerify`, `verifiedBy`/`verifiedDevice`, `approvedVerified`,
`spawnDeadlineOf`, `spawnedBy`/`spawnedRef`, `audited`) is in the model but not
tabulated above.

The `*` shadow variables exist only so that temporal properties become
single-state invariants Apalache can check: `prevConsumed`/`prevAuditLen`
remember the previous state (S6), and `approvedChallenge`, `approvedBy`,
`approvals`, `executedAt`, `enrolledVia` record what actually happened at a
transition, independently of the guard that allowed it.

### Bounded parameters

Apalache needs finite domains; the simulator uses the same bounds:

| parameter | value |
| --- | --- |
| approval ids | `{0, 1, 2}` |
| credential ids | `{"c1", "c2"}` |
| identities | `{"alice", "bob"}` |
| devices | `{"d1", "d2"}` |
| statement hashes | `{"h0", "h1", "h2"}` |
| enrollment origins | `{"console", "remote"}` |
| TTL | 3 steps |
| clock | ticks by 1 from 0, capped at 10 (`MAX_NOW`) |

## Invariants

Each is a `val` in `tsapprove.qnt` with a comment naming the SPEC property.

| invariant | SPEC | meaning | checked |
| --- | --- | --- | --- |
| `inv_s1` | S1 | everything executed was consumed, is still `consumed`, and has an approval | symbolically + simulated |
| `inv_s2` | S2 | an approval is over its own id's challenge; challenges are injective | symbolically + simulated |
| `inv_s3` | S3 | record is `consumed` iff in `consumed`; an id is approved at most once | symbolically + simulated |
| `inv_s4` | S4 | nothing executes after its deadline | symbolically + simulated |
| `inv_s5` | S5 | every approval used a registered credential bound to an admitted identity | symbolically + simulated |
| `inv_s6` | S6 | `consumed` only grows | symbolically + simulated |
| `inv_audit_append` | S6 | the audit log only appends (`auditLen` never decreases) | symbolically + simulated |
| `inv_s7` | S7 | every registered credential was enrolled via a legitimate window: console window open, or the one-time bootstrap window | symbolically + simulated |
| `inv_s8` | S8 | every registered credential is bound to BOTH a legitimate identity and a legitimate device (pair grant) | symbolically + simulated |
| `inv_s9` | S9 | every successful approval was presented from exactly the device the credential was enrolled from (pair required) | symbolically + simulated |
| `inv_s10` | S10 | sealing implies a credential was registered, and the bootstrap window cannot exist once sealed (one-shot bootstrap) | symbolically + simulated |

L1 (liveness) is not checked: Apalache in this setup checks safety
invariants only, and no liveness encoding is provided.

## Running

### Simulator (fast)

```sh
$Q run --main=tsapprove --invariant=inv_s1 --max-steps=8 --max-samples=200 spec/tsapprove.qnt
```

Observed for every invariant (`inv_s1` … `inv_s10`, `inv_audit_append`):

```
inv_s1           [ok] No violation found (25ms at 8000 traces/second).
inv_s2           [ok] No violation found (25ms at 8000 traces/second).
inv_s3           [ok] No violation found (25ms at 8000 traces/second).
inv_s4           [ok] No violation found (25ms at 8000 traces/second).
inv_s5           [ok] No violation found (25ms at 8000 traces/second).
inv_s6           [ok] No violation found (24ms at 8333 traces/second).
inv_s7           [ok] No violation found (24ms at 8333 traces/second).
inv_s8           [ok] No violation found (34ms at 5882 traces/second).
inv_s9           [ok] No violation found (29ms at 6897 traces/second).
inv_s10          [ok] No violation found (28ms at 7143 traces/second).
inv_audit_append [ok] No violation found (24ms at 8333 traces/second).
```

### Apalache (symbolic)

```sh
$Q verify --main=tsapprove --invariant=inv_s1 --max-steps=6 spec/tsapprove.qnt
```

Observed for every invariant:

```
inv_s1           [ok] No violation found (5089ms).
inv_s2           [ok] No violation found (4966ms).
inv_s3           [ok] No violation found (5134ms).
inv_s4           [ok] No violation found (4821ms).
inv_s5           [ok] No violation found (4908ms).
inv_s6           [ok] No violation found (4774ms).
inv_s7           [ok] No violation found (4786ms).
inv_s8           [ok] No violation found.
inv_s9           [ok] No violation found.
inv_s10          [ok] No violation found.
inv_audit_append [ok] No violation found (4724ms).
```

Nothing needed to be dropped: all eleven invariants are symbolically checked
at 6 steps with the bounds above.

### Witness runs

`spec/tsapprove.qnt` also contains six `run` definitions ending in
`Test` (`happyPathTest`, `bootstrapPathTest`, `bootstrapRotateTest`,
`bootstrapRevokeTest`, `expiryPathTest`, `denialPathTest`); they are not
invariants but executable traces proving the safe states are reachable (so the
invariant checks are not vacuous):

```sh
$Q test spec/tsapprove.qnt
```

```
tsapprove
    ok happyPathTest passed 1 test(s)
    ok bootstrapPathTest passed 1 test(s)
    ok bootstrapRotateTest passed 1 test(s)
    ok bootstrapRevokeTest passed 1 test(s)
    ok expiryPathTest passed 1 test(s)
    ok denialPathTest passed 1 test(s)

  6 passing (69ms)
```

## Mutants

`spec/mutants/` holds one copy of the model per invariant with exactly one
deliberate bug. Each mutant keeps the module name `tsapprove`, so it is run
with `--main=tsapprove` and the matching invariant. Mutants are checked with
the simulator (bounds vary because some bugs need a longer trace than 8
steps); `mut_s1` was also checked with Apalache.

| mutant | bug introduced | invariant | bounds | observed |
| --- | --- | --- | --- | --- |
| `mut_s1.qnt` | `execute` no longer requires `records.get(id) == "consumed"` | `inv_s1` | `--max-steps=8 --max-samples=200` | `[violation] Found an issue (19ms …)` `❌ inv_s1` |
| `mut_s2.qnt` | `approve` no longer requires `h == challengeOf.get(id)` | `inv_s2` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s2` |
| `mut_s3.qnt` | `approve` no longer requires the record to be `pending` (re-approval) | `inv_s3` | `--max-steps=12 --max-samples=5000` | `[violation] … ❌ inv_s3` |
| `mut_s4.qnt` | `execute` no longer requires `now <= expiresOf.get(id)` | `inv_s4` | `--max-steps=16 --max-samples=20000` | `[violation] … ❌ inv_s4` |
| `mut_s5.qnt` | `approve` no longer requires the credential's identity to be in `policy` | `inv_s5` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s5` |
| `mut_s6.qnt` | `deny` accepts any record and removes the id from `consumed` | `inv_s6` | `--max-steps=12 --max-samples=5000` | `[violation] … ❌ inv_s6` |
| `mut_audit.qnt` | `deny` decrements `auditLen` instead of appending | `inv_audit_append` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_audit_append` |
| `mut_s7_window.qnt` | `enroll` no longer requires the window to be open | `inv_s7` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s7` |
| `mut_s7_console.qnt` | `enroll` no longer requires the console origin | `inv_s7` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s7` |
| `mut_s8.qnt` | `enroll` records no bound device (`boundDevice` never set) | `inv_s8` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s8` |
| `mut_s9.qnt` | `approve` no longer requires the presenting device to match the enrolled one | `inv_s9` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s9` |
| `mut_s10.qnt` | `bootstrapEnroll` seals without registering the credential | `inv_s10` | `--max-steps=8 --max-samples=200` | `[violation] … ❌ inv_s10` |

Exact commands (from the repository root):

```sh
$Q run --main=tsapprove --invariant=inv_s1 --max-steps=8 --max-samples=200 spec/mutants/mut_s1.qnt
$Q run --main=tsapprove --invariant=inv_s2 --max-steps=8 --max-samples=200 spec/mutants/mut_s2.qnt
$Q run --main=tsapprove --invariant=inv_s3 --max-steps=12 --max-samples=5000 spec/mutants/mut_s3.qnt
$Q run --main=tsapprove --invariant=inv_s4 --max-steps=16 --max-samples=20000 spec/mutants/mut_s4.qnt
$Q run --main=tsapprove --invariant=inv_s5 --max-steps=8 --max-samples=200 spec/mutants/mut_s5.qnt
$Q run --main=tsapprove --invariant=inv_s6 --max-steps=12 --max-samples=5000 spec/mutants/mut_s6.qnt
$Q run --main=tsapprove --invariant=inv_audit_append --max-steps=8 --max-samples=200 spec/mutants/mut_audit.qnt
$Q run --main=tsapprove --invariant=inv_s7 --max-steps=8 --max-samples=200 spec/mutants/mut_s7_window.qnt
$Q run --main=tsapprove --invariant=inv_s7 --max-steps=8 --max-samples=200 spec/mutants/mut_s7_console.qnt
$Q run --main=tsapprove --invariant=inv_s8 --max-steps=8 --max-samples=200 spec/mutants/mut_s8.qnt
$Q run --main=tsapprove --invariant=inv_s9 --max-steps=8 --max-samples=200 spec/mutants/mut_s9.qnt
$Q run --main=tsapprove --invariant=inv_s10 --max-steps=8 --max-samples=200 spec/mutants/mut_s10.qnt
```

Full observed lines:

```
mut_s1         [violation] Found an issue (19ms at 1053 traces/second).   ❌ inv_s1
mut_s2         [violation] Found an issue (21ms at 8143 traces/second).   ❌ inv_s2
mut_s3         [violation] Found an issue (33ms at 9242 traces/second).   ❌ inv_s3
mut_s4         [violation] Found an issue (393ms at 11435 traces/second). ❌ inv_s4
mut_s5         [violation] Found an issue (21ms at 7429 traces/second).   ❌ inv_s5
mut_s6         [violation] Found an issue (45ms at 11667 traces/second).  ❌ inv_s6
mut_audit      [violation] Found an issue (19ms at 1158 traces/second).   ❌ inv_audit_append
mut_s7_window  [violation] Found an issue (18ms at 1056 traces/second).   ❌ inv_s7
mut_s7_console [violation] Found an issue (19ms at 1842 traces/second).   ❌ inv_s7
```

(The mutants are regenerated mechanically from the base model by
`spec/regen_mutants.py`, which applies each bug to the named action block
and re-checks every mutant; its last full run reported all twelve
mutants violating their paired invariant. The per-mutant timing lines
above were observed on an earlier generation; the bugs are identical.)

`mut_s1` under Apalache:

```sh
$Q verify --main=tsapprove --invariant=inv_s1 --max-steps=6 spec/mutants/mut_s1.qnt
# [violation] Found an issue (4236ms).  ❌ inv_s1
```

## What is not modelled

- Statement bytes, canonical encoding, and the SHA-256 challenge derivation
  (that is Dafny's P1). A statement is identified by an injected challenge
  hash; `submit` keeps `id -> hash` injective.
- `execute(id, cmd)` models only the state transition: the command is opaque
  (no argv is modelled), and `finish(id)` (the caller collecting the result)
  changes nothing safety-relevant, so it is omitted.
- WebAuthn cryptography, `sign_count`, origin/rpId checks: `approve` stands
  for a verified assertion.  The daemon's clone-counter policy (TSA-11:
  monotonic, warning-only, zero allowed for synced passkeys) sits outside the
  model as well, so a `clone_warning` trace line replays as a no-op and does
  not change `auditLen`.
- `WhoIs`, tailnet reachability, and self/routed-connection rejection (§2):
  `authorize` admits an identity into `policy` directly.
- The actual audit entries (only the append counter is modelled).
- L1 liveness.
- The Go pending store and concurrency (P7).
