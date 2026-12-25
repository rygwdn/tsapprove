// tsapprove protocol model (SPEC.md §5), TSA-07 verification hardening.
//
// The model is deliberately small and bounded so Apalache can check it
// symbolically: 3 approval ids, 2 credentials, 2 identities, 2 devices,
// 3 statement hashes, 2 executable references, 2 bootstrap keys,
// 3 principals (requester / UI / root), a clock that ticks by one up to
// MAX_NOW, and a TTL of 3 steps.  Every action assigns every state variable
// explicitly (no implicit stuttering), so a step is always fully determined
// by the action taken.
//
// Shadow/history variables exist only so that temporal properties become
// state invariants Apalache can check:
//   prevConsumed / prevAuditLen  snapshot of the previous state (S6)
//   approvedChallenge / approvedBy / approvedDevice / approvals / executedAt
//                    / enrolledVia
//                    record *what actually happened* at a transition, so an
//                    invariant can compare it against the protocol rules.
//
// Hardening additions (TSA-07):
//   * principals: the three actors of SPEC §1 are modelled.  Root-only
//     actions (openEnrollWindow, bootstrapBegin, bootstrapRevoke, execute)
//     take a `by` parameter drawn from PRINCIPALS, so the checker explores
//     the UI and the requester *trying* to use them; the guards refuse, and
//     the shadow variables windowOpenedBy / bootstrapBy / spawnedBy record
//     who actually acted, independently of the guards.
//   * signature verification is separated from the decision: verifyAssertion
//     performs the cryptographic half (registered credential, challenge
//     match, device pair, unexpired record) and pins a live verification on
//     the id; approve consumes only a live verification, checks admission
//     (policy), and stamps the spawn deadline.  The `liveVerify` token is
//     consumed by the decision, so a verification cannot be replayed onto a
//     second decision.
//   * bootstrap claims are adversarial: bootstrapBegin issues a one-time
//     key and a window deadline; bootstrapClaim must present the key while
//     the window is open, unexpired and unclaimed, and locks the
//     (identity, device) pair; bootstrapEnroll can only register that exact
//     pair.  A second begin revokes the previous window and claim and
//     reissues a fresh key; bootstrapRevoke cancels explicitly.  The
//     claim-time facts (claimKeyOK, claimFresh) are shadows so dropping a
//     guard is observable.
//   * executable reference and spawn deadline: submit records the executable
//     the statement names; execute spawns exactly that reference, only as
//     the root principal, before both the record deadline and the spawn
//     deadline stamped at approval.

module tsapprove {

  // ---------------------------------------------------------------- bounds
  pure val IDS        = Set(0, 1, 2)
  pure val CRED_IDS   = Set("c1", "c2")
  pure val IDENTITIES = Set("alice", "bob")
  pure val DEVICES    = Set("d1", "d2")
  pure val HASHES     = Set("h0", "h1", "h2")
  pure val ORIGINS    = Set("console", "remote")
  pure val EXES       = Set("e0", "e1")            // executable references (argv[0])
  pure val KEYS       = Set("k1", "k2")            // bootstrap one-time keys
  pure val PRINCIPALS = Set("root", "ui", "requester")
  pure val TTL        = 3                          // record deadline, in steps
  pure val MAX_NOW    = 10
  pure val BOOTSTRAP_TTL = 3                      // bootstrap window, in steps
  pure val SPAWN_TTL  = 2                          // spawn deadline after approval

  // ----------------------------------------------------------------- state
  // SPEC §5: state: pending : id -> Pending | Denied | Consumed | Expired
  var records: int -> str            // id -> "pending" | "denied" | "consumed" | "expired"
  var consumed: Set[int]             // SPEC §5: consumed : Set[id]
  var now: int                       // SPEC §5: now : int
  var creds: Set[str]                // SPEC §5: creds : Set[credId]
  var policy: Set[str]               // SPEC §5: policy : Set[identity]
  // Supporting state:
  var boundIdentity: str -> str      // credId -> identity bound at enrollment (§4)
  var boundDevice: str -> str        // credId -> device bound at enrollment (§4 pair)
  var executed: Set[int]             // ids that reached execute()
  var auditLen: int                  // monotone append counter for the audit log
  var enrollWindowOpen: bool         // §4 enrollment window
  var bootstrapOpen: bool            // §4.1 first-approver bootstrap window
  var sealed: bool                   // §4.1 durable seal: bootstrap completed
  var challengeOf: int -> str        // id -> statement challenge, fixed at submit
  var expiresOf: int -> int          // id -> deadline (submit time + TTL)
  var execRefOf: int -> str          // id -> executable reference named at submit
  // Principals (TSA-07):
  var windowOpenedBy: str            // principal that opened the enroll window
  var bootstrapBy: str               // principal that opened the bootstrap window
  var bootstrapKey: str              // the one-time bootstrap key in force
  var bootstrapExpires: int          // bootstrap window deadline (0 while closed)
  var spawnedBy: int -> str          // id -> principal that spawned (S1 root-only)
  // Bootstrap claim lock and claim-time facts (§4.1, TSA-07):
  var claimIdentity: str             // locked claiming identity ("" while unclaimed)
  var claimDevice: str               // locked claiming device
  var claimKeyOK: bool               // the claim presented the key in force
  var claimFresh: bool               // the claim arrived before the window deadline
  var claimsIssued: int              // claims accepted on the current window
  var bootstrapCred: str             // credential created by bootstrap (stable after sealing)
  var verifiedChallenge: int -> str  // challenge covered by the verified signature
  var spawnAudited: Set[int]           // executions with a successful audit append
  // Signature verification, separated from the decision (§4 step 5, TSA-07):
  var liveVerify: Set[int]           // ids with a live verified assertion
  var verifiedBy: int -> str         // id -> credential that verified
  var verifiedDevice: int -> str      // id -> device the assertion presented
  var approvedVerified: Set[int]      // ids whose decision consumed a live verification
  var spawnDeadlineOf: int -> int     // id -> spawn deadline stamped at approval
  // Shadow state (records what happened, used by invariants):
  var approvedChallenge: int -> str  // id -> challenge the approval was made over
  var approvedBy: int -> str         // id -> credential that approved it
  var approvedDevice: int -> str     // id -> device the approval was presented from
  var approvals: int -> int          // id -> how many successful approvals
  var executedAt: int -> int         // id -> clock when it was executed
  var enrolledVia: str -> str        // credId -> "<origin>-<window open|closed>"
  var spawnedRef: int -> str         // id -> executable actually spawned
  var audited: Set[int]              // ids whose decision/execution appended audit
  var prevConsumed: Set[int]         // consumed as of the previous state
  var prevAuditLen: int              // auditLen as of the previous state

  // --------------------------------------------------------------- actions
  // SPEC §5 action submit: create a pending record for a statement.  The
  // requester principal needs no admission — submission only creates work.
  action submit(id: int, h: str, exe: str): bool = all {
    not(id.in(records.keys())),
    id.in(IDS),
    h.in(HASHES),
    exe.in(EXES),
    // §3: a challenge is derived from the statement; keep the map injective.
    challengeOf.keys().forall(k => challengeOf.get(k) != h),
    records' = records.put(id, "pending"),
    challengeOf' = challengeOf.put(id, h),
    expiresOf' = expiresOf.put(id, now + TTL),
    execRefOf' = execRefOf.put(id, exe),
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action authorize(peer): admit an identity into the policy.
  // SPEC §2: admission is a Tailscale-derived decision (WhoIs + the verified
  // policy of core/Policy.dfy); the model is parameterised by this action
  // and trace replay only ever takes it from an observed admission fact.
  action authorize(identity: str): bool = all {
    identity.in(IDENTITIES),
    policy' = policy.union(Set(identity)),
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action enroll; SPEC §4 enrollment and S7.
  // Only while the window is open, only from the console, and the credential
  // is bound to the full (identity, device) pair (S5/S8).
  action enroll(c: str, identity: str, device: str, origin: str): bool = all {
    c.in(CRED_IDS),
    not(c.in(creds)),
    identity.in(IDENTITIES),
    device.in(DEVICES),
    origin.in(ORIGINS),
    enrollWindowOpen,
    origin == "console",
    creds' = creds.union(Set(c)),
    boundIdentity' = boundIdentity.put(c, identity),
    boundDevice' = boundDevice.put(c, device),
    // Shadow record: computed from the *actual* window state and origin,
    // independent of the guards above, so dropping a guard is observable.
    enrolledVia' = enrolledVia.put(c,
      if (enrollWindowOpen and origin == "console") "console-open"
      else if (origin == "console") "console-closed"
      else if (enrollWindowOpen) "remote-open"
      else "remote-closed"),
    records' = records,
    consumed' = consumed,
    now' = now,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4: `tsapproved enroll` opens the 5-minute window.  Root at the console:
  // the `by` parameter is drawn from PRINCIPALS so the checker explores a
  // UI or requester attempt, and the shadow records who actually opened.
  action openEnrollWindow(by: str): bool = all {
    by.in(PRINCIPALS),
    by == "root",
    not(enrollWindowOpen),
    enrollWindowOpen' = true,
    windowOpenedBy' = by,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  action closeEnrollWindow: bool = all {
    enrollWindowOpen,
    enrollWindowOpen' = false,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1: `tsapproved bootstrap enroll` opens the one-time first-approver
  // window.  Only while the registry is empty and bootstrap is not sealed.
  // A second begin while the window is open revokes it: the previous key
  // and claim are discarded and a fresh key is issued (nonce rotation).
  action bootstrapBegin(by: str, key: str): bool = all {
    by.in(PRINCIPALS),
    by == "root",
    key.in(KEYS),
    not(sealed),
    creds == Set(),
    bootstrapOpen' = true,
    bootstrapBy' = by,
    bootstrapKey' = key,
    bootstrapExpires' = now + BOOTSTRAP_TTL,
    // Revocation: the previous claim, if any, is void.
    claimIdentity' = "",
    claimDevice' = "",
    claimKeyOK' = false,
    claimFresh' = false,
    claimsIssued' = 0,
    bootstrapCred' = "",
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1: root cancels the open window outright.  The key and any claim are
  // revoked; nothing was registered and nothing is sealed.
  action bootstrapRevoke(by: str): bool = all {
    by.in(PRINCIPALS),
    by == "root",
    bootstrapOpen,
    bootstrapOpen' = false,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = "",
    bootstrapExpires' = 0,
    claimIdentity' = "",
    claimDevice' = "",
    claimKeyOK' = false,
    claimFresh' = false,
    claimsIssued' = 0,
    bootstrapCred' = "",
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1 step 4: an admitted browser claims the open window by proving the
  // key.  The claim locks the (identity, device) pair of the claiming
  // connection; identity and device come from the tailnet peer, never from
  // the body.  A window accepts at most one claim, and only before its
  // deadline.  The claim-time facts are recorded as shadows so a dropped
  // guard (wrong key, expired window, second claim) is observable.
  action bootstrapClaim(identity: str, device: str, key: str): bool = all {
    identity.in(IDENTITIES),
    device.in(DEVICES),
    key.in(KEYS),
    bootstrapOpen,
    not(sealed),
    claimIdentity == "",
    key == bootstrapKey,
    now <= bootstrapExpires,
    claimIdentity' = identity,
    claimDevice' = device,
    claimKeyOK' = key == bootstrapKey,
    claimFresh' = now <= bootstrapExpires,
    claimsIssued' = claimsIssued + 1,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1 step 5: the claimed window completes: the first credential is
  // registered, bound to the *claimed* (identity, device) pair, and
  // bootstrap is sealed durably.  The registry must still be empty (a
  // console enrollment closes the window for good) and the registration
  // must happen inside the window deadline.  The shadow records the
  // *actual* window state, so a skipped or forged claim is observable.
  action bootstrapEnroll(c: str, identity: str, device: str): bool = all {
    c.in(CRED_IDS),
    not(c.in(creds)),
    creds == Set(),
    identity.in(IDENTITIES),
    device.in(DEVICES),
    bootstrapOpen,
    not(sealed),
    now <= bootstrapExpires,
    claimIdentity == identity,
    claimDevice == device,
    claimKeyOK,
    claimFresh,
    creds' = Set(c),
    boundIdentity' = boundIdentity.put(c, identity),
    boundDevice' = boundDevice.put(c, device),
    enrolledVia' = enrolledVia.put(c,
      if (bootstrapOpen) "bootstrap-open" else "bootstrap-closed"),
    bootstrapOpen' = false,
    sealed' = true,
    records' = records,
    consumed' = consumed,
    now' = now,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapBy' = bootstrapBy,
    // The key dies with the window: it is single-use by construction.
    bootstrapKey' = "",
    bootstrapExpires' = 0,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = c,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
  }

  // §4 step 5, cryptographic half: the WebAuthn envelope is verified over
  // *this* record's challenge by a registered credential presenting its
  // enrolled device, while the record is pending and inside its deadline.
  // This action only pins a live verification token on the id; it changes
  // no protocol state, so a verified assertion alone executes nothing.
  action verifyAssertion(id: int, c: str, h: str, device: str): bool = all {
    id.in(IDS),
    id.in(records.keys()),
    records.get(id) == "pending",
    id.in(expiresOf.keys()),
    now <= expiresOf.get(id),
    c.in(CRED_IDS),
    c.in(creds),
    c.in(boundIdentity.keys()),
    c.in(boundDevice.keys()),
    boundDevice.get(c) == device,
    id.in(challengeOf.keys()),
    h == challengeOf.get(id),
    liveVerify' = liveVerify.union(Set(id)),
    verifiedBy' = verifiedBy.put(id, c),
    verifiedDevice' = verifiedDevice.put(id, device),
    verifiedChallenge' = verifiedChallenge.put(id, h),
    approvedVerified' = approvedVerified,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4 step 5, decision half (the Dafny kernel's Decide): consume the record
  // only when a live verification exists for this id, the verifying
  // credential's bound identity is admitted by the policy, and the record
  // is still pending inside its deadline.  The verification token is
  // consumed here, so an assertion can be spent on at most one decision.
  // Approval stamps the spawn deadline (§4 step 6: consume, audit, spawn
  // are one atomic step in the daemon; the model separates spawn so S4 and
  // the spawn deadline can be checked independently).
  action approve(id: int): bool = all {
    id.in(IDS),
    id.in(records.keys()),
    records.get(id) == "pending",
    id.in(liveVerify),
    id.in(verifiedBy.keys()),
    verifiedBy.get(id).in(boundIdentity.keys()),
    boundIdentity.get(verifiedBy.get(id)).in(policy),
    id.in(verifiedChallenge.keys()),
    id.in(expiresOf.keys()),
    now <= expiresOf.get(id),
    id.in(challengeOf.keys()),
    records' = records.set(id, "consumed"),
    consumed' = consumed.union(Set(id)),
    approvedChallenge' = approvedChallenge.put(id, verifiedChallenge.get(id)),
    approvedBy' = approvedBy.put(id, verifiedBy.get(id)),
    approvedDevice' = approvedDevice.put(id, verifiedDevice.get(id)),
    approvals' = approvals.put(id, 1 + (if (id.in(approvals.keys())) approvals.get(id) else 0)),
    approvedVerified' = if (id.in(liveVerify)) approvedVerified.union(Set(id)) else approvedVerified,
    liveVerify' = liveVerify.exclude(Set(id)),
    spawnDeadlineOf' = spawnDeadlineOf.put(id, now + SPAWN_TTL),
    auditLen' = auditLen + 1,
    audited' = audited.union(Set(id)),
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action deny; SPEC §4 "Deny is a button on the same page".
  action deny(id: int): bool = all {
    id.in(records.keys()),
    records.get(id) == "pending",
    records' = records.set(id, "denied"),
    auditLen' = auditLen + 1,
    audited' = audited.union(Set(id)),
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action expire; §4 "a pending record that reaches its deadline
  // becomes expired and can never execute".
  action expire(id: int): bool = all {
    id.in(records.keys()),
    records.get(id) == "pending",
    id.in(expiresOf.keys()),
    now > expiresOf.get(id),
    records' = records.set(id, "expired"),
    auditLen' = auditLen + 1,
    audited' = audited.union(Set(id)),
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action execute(id, cmd); §4 step 6.  Only a consumed record,
  // only once, never past its record deadline nor its spawn deadline, only
  // the executable reference the statement named (the approved command is
  // the executed command), and only as the root principal — the UI has no
  // root and the requester is unprivileged (§1).
  action execute(id: int, exe: str, by: str): bool = all {
    id.in(IDS),
    exe.in(EXES),
    by.in(PRINCIPALS),
    id.in(records.keys()),
    records.get(id) == "consumed",
    id.in(expiresOf.keys()),
    now <= expiresOf.get(id),
    id.in(spawnDeadlineOf.keys()),
    now <= spawnDeadlineOf.get(id),
    id.in(execRefOf.keys()),
    exe == execRefOf.get(id),
    by == "root",
    not(id.in(executed)),
    executed' = executed.union(Set(id)),
    executedAt' = executedAt.put(id, now),
    spawnedRef' = spawnedRef.put(id, exe),
    spawnedBy' = spawnedBy.put(id, by),
    auditLen' = auditLen + 1,
    audited' = audited.union(Set(id)),
    spawnAudited' = spawnAudited.union(Set(id)),
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // Clock tick. Bounded so Apalache has a finite integer range.
  action tick: bool = all {
    now < MAX_NOW,
    now' = now + 1,
    records' = records,
    consumed' = consumed,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    audited' = audited,
    enrollWindowOpen' = enrollWindowOpen,
    windowOpenedBy' = windowOpenedBy,
    bootstrapOpen' = bootstrapOpen,
    bootstrapBy' = bootstrapBy,
    bootstrapKey' = bootstrapKey,
    bootstrapExpires' = bootstrapExpires,
    claimIdentity' = claimIdentity,
    claimDevice' = claimDevice,
    claimKeyOK' = claimKeyOK,
    claimFresh' = claimFresh,
    claimsIssued' = claimsIssued,
    bootstrapCred' = bootstrapCred,
    verifiedChallenge' = verifiedChallenge,
    spawnAudited' = spawnAudited,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    execRefOf' = execRefOf,
    liveVerify' = liveVerify,
    verifiedBy' = verifiedBy,
    verifiedDevice' = verifiedDevice,
    approvedVerified' = approvedVerified,
    spawnDeadlineOf' = spawnDeadlineOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    spawnedBy' = spawnedBy,
    spawnedRef' = spawnedRef,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  action init = all {
    records' = Map(),
    consumed' = Set(),
    now' = 0,
    creds' = Set(),
    boundIdentity' = Map(),
    boundDevice' = Map(),
    policy' = Set(),
    executed' = Set(),
    auditLen' = 0,
    audited' = Set(),
    enrollWindowOpen' = false,
    windowOpenedBy' = "",
    bootstrapOpen' = false,
    bootstrapBy' = "",
    bootstrapKey' = "",
    bootstrapExpires' = 0,
    claimIdentity' = "",
    claimDevice' = "",
    claimKeyOK' = false,
    claimFresh' = false,
    claimsIssued' = 0,
    bootstrapCred' = "",
    verifiedChallenge' = Map(),
    spawnAudited' = Set(),
    sealed' = false,
    challengeOf' = Map(),
    expiresOf' = Map(),
    execRefOf' = Map(),
    liveVerify' = Set(),
    verifiedBy' = Map(),
    verifiedDevice' = Map(),
    approvedVerified' = Set(),
    spawnDeadlineOf' = Map(),
    approvedChallenge' = Map(),
    approvedBy' = Map(),
    approvedDevice' = Map(),
    approvals' = Map(),
    executedAt' = Map(),
    enrolledVia' = Map(),
    spawnedBy' = Map(),
    spawnedRef' = Map(),
    prevConsumed' = Set(),
    prevAuditLen' = 0,
  }

  action step = any {
    nondet id = oneOf(IDS)
    nondet h = oneOf(HASHES)
    nondet exe = oneOf(EXES)
    submit(id, h, exe),
    nondet id = oneOf(IDS)
    nondet c = oneOf(CRED_IDS)
    nondet h = oneOf(HASHES)
    nondet device = oneOf(DEVICES)
    verifyAssertion(id, c, h, device),
    nondet id = oneOf(IDS)
    approve(id),
    nondet id = oneOf(IDS)
    deny(id),
    nondet id = oneOf(IDS)
    expire(id),
    nondet id = oneOf(IDS)
    nondet exe = oneOf(EXES)
    nondet by = oneOf(PRINCIPALS)
    execute(id, exe, by),
    nondet identity = oneOf(IDENTITIES)
    authorize(identity),
    nondet c = oneOf(CRED_IDS)
    nondet identity = oneOf(IDENTITIES)
    nondet device = oneOf(DEVICES)
    nondet origin = oneOf(ORIGINS)
    enroll(c, identity, device, origin),
    nondet by = oneOf(PRINCIPALS)
    openEnrollWindow(by),
    closeEnrollWindow,
    nondet by = oneOf(PRINCIPALS)
    nondet key = oneOf(KEYS)
    bootstrapBegin(by, key),
    nondet by = oneOf(PRINCIPALS)
    bootstrapRevoke(by),
    nondet identity = oneOf(IDENTITIES)
    nondet device = oneOf(DEVICES)
    nondet key = oneOf(KEYS)
    bootstrapClaim(identity, device, key),
    nondet c = oneOf(CRED_IDS)
    nondet identity = oneOf(IDENTITIES)
    nondet device = oneOf(DEVICES)
    bootstrapEnroll(c, identity, device),
    tick,
  }

  // ------------------------------------------------------------ invariants

  // SPEC §5 S1: no execution without approval. Anything executed was
  // consumed, is still recorded consumed, and has an approval over it.
  val inv_s1 =
    executed.forall(id =>
      id.in(consumed)
      and id.in(records.keys())
      and records.get(id) == "consumed"
      and id.in(approvedChallenge.keys()))

  // SPEC §5 S2: binding. A challenge maps to exactly one statement, and an
  // approval recorded for an id is over that id's own statement challenge.
  val inv_s2 =
    verifiedChallenge.keys().forall(id =>
      id.in(challengeOf.keys())
      and verifiedChallenge.get(id) == challengeOf.get(id))
    and approvedChallenge.keys().forall(id =>
      id.in(challengeOf.keys())
      and approvedChallenge.get(id) == challengeOf.get(id))
    and challengeOf.keys().forall(i =>
      challengeOf.keys().forall(j =>
        (challengeOf.get(i) == challengeOf.get(j)) implies i == j))

  // SPEC §5 S3: single use. A record is consumed iff it is in the consumed
  // set, and an id is approved at most once.
  val inv_s3 =
    records.keys().forall(id =>
      (records.get(id) == "consumed") iff id.in(consumed))
    and approvals.keys().forall(id => approvals.get(id) <= 1)

  // SPEC §5 S4: expiry. Nothing executes after its deadline — neither the
  // record deadline nor the spawn deadline stamped at approval
  // (expiry-before-spawn is impossible).
  val inv_s4 =
    executed.forall(id => id.in(executedAt.keys()))
    and executedAt.keys().forall(id =>
      id.in(expiresOf.keys())
      and executedAt.get(id) <= expiresOf.get(id)
      and id.in(spawnDeadlineOf.keys())
      and executedAt.get(id) <= spawnDeadlineOf.get(id))

  // SPEC §5 S5: authority. Every approval came from a registered credential
  // whose bound identity is admitted by the policy.
  val inv_s5 =
    approvedBy.keys().forall(id =>
      approvedBy.get(id).in(creds)
      and approvedBy.get(id).in(boundIdentity.keys())
      and boundIdentity.get(approvedBy.get(id)).in(policy))

  // SPEC §5 S6: monotonicity of `consumed` (only grows).
  val inv_s6 = prevConsumed.subseteq(consumed)

  // SPEC §5 S6 (audit half): the audit log only appends.
  val inv_audit_append = prevAuditLen <= auditLen

  // SPEC §5 S7: enrollment only while a legitimate window is open. Every
  // registered credential carries the shadow record of the conditions that
  // actually held when it was enrolled: console window, or the one-time
  // bootstrap window.  The enroll window itself can only have been opened
  // by the root principal (§4: root at the console).
  val inv_s7 =
    creds.forall(c =>
      c.in(enrolledVia.keys())
      and (enrolledVia.get(c) == "console-open"
           or enrolledVia.get(c) == "bootstrap-open"))
    and ((not(enrollWindowOpen)) or windowOpenedBy == "root")

  // SPEC §5 S8 (pair grant): every registered credential is bound to BOTH a
  // legitimate identity and a legitimate device. No half-bound credential
  // can exist.
  val inv_s8 =
    creds.forall(c =>
      c.in(boundIdentity.keys())
      and c.in(boundDevice.keys())
      and boundIdentity.get(c).in(IDENTITIES)
      and boundDevice.get(c).in(DEVICES))

  // SPEC §5 S9 (pair required): every successful approval presented exactly
  // the device the credential was enrolled from — recorded in the shadow
  // state, independently of the guard.
  val inv_s9 =
    approvedBy.keys().forall(id =>
      approvedBy.get(id).in(boundDevice.keys())
      and approvedDevice.get(id) == boundDevice.get(approvedBy.get(id)))

  // SPEC §5 S10 (one-shot bootstrap): sealing implies a credential was
  // registered, and the bootstrap window can only exist while nothing is
  // sealed. There is no path back to an open window after the first
  // enrollment.
  val inv_s10 =
    (sealed implies creds.size() >= 1)
    and (bootstrapOpen implies not(sealed))

  // TSA-07 (bootstrap claims): a claim exists only if it presented the key
  // in force, inside the window deadline, on an open unsealed window, and
  // sealing can only have consumed a legitimate claim of the exact pair the
  // credential is bound to (no forged, expired, or skipped claims).
  val inv_claim =
    ((claimIdentity != "") implies
      (claimIdentity.in(IDENTITIES)
       and claimDevice.in(DEVICES)
       and claimKeyOK
       and claimFresh
       and ((bootstrapOpen and not(sealed)) or sealed)))
    and (bootstrapOpen implies bootstrapBy == "root")
    and (claimsIssued <= 1)
    and (sealed implies
      (bootstrapCred.in(creds)
       and boundIdentity.get(bootstrapCred) == claimIdentity
       and boundDevice.get(bootstrapCred) == claimDevice))

  // TSA-07 (verification separated from decision): every approval consumed
  // a live, previously pinned verification for exactly that id — no
  // decision on an unverified or replayed assertion.
  val inv_verify =
    approvedBy.keys().forall(id => id.in(approvedVerified))

  // TSA-07 (audit): every approval decision and every execution appended
  // its audit entry — consume-and-spawn cannot outlive a failed audit.
  val inv_audit_decision =
    approvedBy.keys().forall(id => id.in(audited))
    and executed.forall(id => id.in(audited) and id.in(spawnAudited))

  // TSA-07 (executable reference): everything executed spawned exactly the
  // executable the statement named — the approved command is the executed
  // command (§10.4).
  val inv_exec_ref =
    executed.forall(id =>
      id.in(execRefOf.keys())
      and id.in(spawnedRef.keys())
      and spawnedRef.get(id) == execRefOf.get(id))

  // TSA-07 (principals): only the root principal ever spawns (§1: the UI
  // has no root and cannot execute anything; the requester is unprivileged).
  val inv_spawn_root =
    executed.forall(id =>
      id.in(spawnedBy.keys())
      and spawnedBy.get(id) == "root")

  // ------------------------------------------------------------- liveness

  // SPEC §5 L1: under weak fairness on the clock and on the expiry sweep,
  // every pending record whose deadline is inside the clock horizon
  // eventually leaves `pending`.  Fairness is an assumption of the property
  // (unfair behaviors — a stuttering daemon that never sweeps — vacuously
  // satisfy it); records whose deadline exceeds MAX_NOW cannot be due within
  // the bounded clock and are excluded from the claim.
  temporal l1_pending_leaves_pending =
    (tick.weakFair(Set(now))
     and (IDS.forall(id => expire(id)).weakFair(Set(records))))
    implies
    IDS.forall(id =>
      always(
        (id.in(records.keys())
         and records.get(id) == "pending"
         and id.in(expiresOf.keys())
         and expiresOf.get(id) <= MAX_NOW)
        implies eventually(not(id.in(records.keys()))
                          or records.get(id) != "pending")))

  // -------------------------------------------------- witness runs (quint test)
  // Not invariants: executable traces that show the safe states are reachable,
  // so the invariant checks above are not vacuous.

  run happyPathTest =
    init
      .then(openEnrollWindow("root"))
      .then(enroll("c1", "alice", "d1", "console"))
      .then(authorize("alice"))
      .then(submit(0, "h0", "e0"))
      .then(verifyAssertion(0, "c1", "h0", "d1"))
      .then(approve(0))
      .then(execute(0, "e0", "root"))
      .expect(executed == Set(0))
      .expect(records.get(0) == "consumed")
      .expect(spawnedRef.get(0) == "e0")
      .expect(spawnedBy.get(0) == "root")

  run bootstrapPathTest =
    init
      .then(bootstrapBegin("root", "k1"))
      .then(bootstrapClaim("alice", "d1", "k1"))
      .then(bootstrapEnroll("c1", "alice", "d1"))
      .then(authorize("alice"))
      .then(submit(0, "h0", "e0"))
      .then(verifyAssertion(0, "c1", "h0", "d1"))
      .then(approve(0))
      .then(execute(0, "e0", "root"))
      .expect(sealed)
      .expect(not(bootstrapOpen))
      .expect(executed == Set(0))
      .expect(claimKeyOK)

  // A second begin while the window is open revokes the first window and
  // its claim, and reissues a fresh key: the old claim cannot complete.
  run bootstrapRotateTest =
    init
      .then(bootstrapBegin("root", "k1"))
      .then(bootstrapClaim("alice", "d1", "k1"))
      .then(bootstrapBegin("root", "k2"))
      .expect(bootstrapOpen)
      .expect(bootstrapKey == "k2")
      .expect(claimIdentity == "")

  // Root cancels the open window: the key and claim are revoked, nothing
  // is sealed and nothing can enroll.
  run bootstrapRevokeTest =
    init
      .then(bootstrapBegin("root", "k1"))
      .then(bootstrapClaim("alice", "d1", "k1"))
      .then(bootstrapRevoke("root"))
      .expect(not(bootstrapOpen))
      .expect(claimIdentity == "")
      .expect(bootstrapKey == "")

  run expiryPathTest =
    init
      .then(submit(0, "h0", "e0"))
      .then(tick)
      .then(tick)
      .then(tick)
      .then(tick)
      .then(expire(0))
      .expect(records.get(0) == "expired")

  run denialPathTest =
    init
      .then(submit(0, "h0", "e0"))
      .then(deny(0))
      .expect(records.get(0) == "denied")
}
