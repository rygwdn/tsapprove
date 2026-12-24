// tsapprove protocol model (SPEC.md §5).
//
// The model is deliberately small and bounded so Apalache can check it
// symbolically: 3 approval ids, 2 credentials, 2 identities, 2 devices,
// 3 statement hashes, a clock that ticks by one up to 6, and a TTL of 3
// steps.  Every action assigns every state variable explicitly (no implicit
// stuttering), so a step is always fully determined by the action taken.
//
// Shadow/history variables exist only so that temporal properties become
// state invariants Apalache can check:
//   prevConsumed / prevAuditLen  snapshot of the previous state (S6)
//   approvedChallenge / approvedBy / approvedDevice / approvals / executedAt
//                    / enrolledVia
//                    record *what actually happened* at a transition, so an
//                    invariant can compare it against the protocol rules.

module tsapprove {

  // ---------------------------------------------------------------- bounds
  pure val IDS        = Set(0, 1, 2)
  pure val CRED_IDS   = Set("c1", "c2")
  pure val IDENTITIES = Set("alice", "bob")
  pure val DEVICES    = Set("d1", "d2")
  pure val HASHES     = Set("h0", "h1", "h2")
  pure val ORIGINS    = Set("console", "remote")
  pure val TTL        = 3
  pure val MAX_NOW    = 6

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
  var auditLen: int                  // monotonic append counter for the audit log
  var enrollWindowOpen: bool         // §4 enrollment window
  var bootstrapOpen: bool            // §4.1 first-approver bootstrap window
  var sealed: bool                   // §4.1 durable seal: bootstrap completed
  var challengeOf: int -> str        // id -> statement challenge, fixed at submit
  var expiresOf: int -> int          // id -> deadline (submit time + TTL)
  // Shadow state (records what happened, used by invariants):
  var approvedChallenge: int -> str  // id -> challenge the approval was made over
  var approvedBy: int -> str         // id -> credential that approved it
  var approvedDevice: int -> str     // id -> device the approval was presented from
  var approvals: int -> int          // id -> how many successful approvals
  var executedAt: int -> int         // id -> clock when it was executed
  var enrolledVia: str -> str        // credId -> "<origin>-<window open|closed>"
  var prevConsumed: Set[int]         // consumed as of the previous state
  var prevAuditLen: int              // auditLen as of the previous state

  // --------------------------------------------------------------- actions
  // SPEC §5 action submit: create a pending record for a statement.
  action submit(id: int, h: str): bool = all {
    not(id.in(records.keys())),
    // §3: a challenge is derived from the statement; keep the map injective.
    challengeOf.keys().forall(k => challengeOf.get(k) != h),
    records' = records.put(id, "pending"),
    challengeOf' = challengeOf.put(id, h),
    expiresOf' = expiresOf.put(id, now + TTL),
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action authorize(peer): admit an identity into the policy.
  // SPEC §2: admission is a Tailscale-derived decision; here it is the
  // policy set the model is parameterised by.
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
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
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
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4: `tsapproved enroll` opens the 5-minute window (root at the console).
  action openEnrollWindow: bool = all {
    not(enrollWindowOpen),
    enrollWindowOpen' = true,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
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
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1: `tsapproved bootstrap enroll` opens the one-time first-approver
  // window.  Only while the registry is empty and bootstrap is not sealed.
  action bootstrapBegin: bool = all {
    not(sealed),
    creds == Set(),
    not(bootstrapOpen),
    bootstrapOpen' = true,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    enrollWindowOpen' = enrollWindowOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1: an admitted browser claims the open window.  The claim itself is
  // not a state change the invariants care about; the registration below is.
  action bootstrapClaim: bool = all {
    bootstrapOpen,
    bootstrapOpen' = bootstrapOpen,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    auditLen' = auditLen,
    enrollWindowOpen' = enrollWindowOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // §4.1: the claimed window completes: the first credential is registered,
  // bound to the (identity, device) pair, and bootstrap is sealed durably.
  // The registry must still be empty (a console enrollment closes the window
  // for good) and the shadow records the *actual* window state.
  action bootstrapEnroll(c: str, identity: str, device: str): bool = all {
    c.in(CRED_IDS),
    not(c.in(creds)),
    creds == Set(),
    identity.in(IDENTITIES),
    device.in(DEVICES),
    bootstrapOpen,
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
    enrollWindowOpen' = enrollWindowOpen,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action approve(cred, assertion); SPEC §4 step 5.
  // The approval is over the challenge of this id (S2), by a registered
  // credential whose bound identity is admitted (S5) and whose bound device
  // matches the device it is presented from (S9), before the deadline.
  action approve(id: int, c: str, h: str, device: str): bool = all {
    id.in(records.keys()),
    records.get(id) == "pending",
    id.in(expiresOf.keys()),
    now <= expiresOf.get(id),
    c.in(creds),
    c.in(boundIdentity.keys()),
    boundIdentity.get(c).in(policy),
    c.in(boundDevice.keys()),
    boundDevice.get(c) == device,
    id.in(challengeOf.keys()),
    h == challengeOf.get(id),
    records' = records.set(id, "consumed"),
    consumed' = consumed.union(Set(id)),
    approvedChallenge' = approvedChallenge.put(id, h),
    approvedBy' = approvedBy.put(id, c),
    approvedDevice' = approvedDevice.put(id, device),
    approvals' = approvals.put(id, 1 + (if (id.in(approvals.keys())) approvals.get(id) else 0)),
    auditLen' = auditLen + 1,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action deny; SPEC §4 "Deny is a button on the same page".
  action deny(id: int): bool = all {
    id.in(records.keys()),
    records.get(id) == "pending",
    records' = records.set(id, "denied"),
    auditLen' = auditLen + 1,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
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
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    executed' = executed,
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
    prevConsumed' = consumed,
    prevAuditLen' = auditLen,
  }

  // SPEC §5 action execute(id, cmd); §4 step 6. Only a consumed record,
  // only once, and never past its deadline (S4).
  action execute(id: int): bool = all {
    id.in(records.keys()),
    records.get(id) == "consumed",
    id.in(expiresOf.keys()),
    now <= expiresOf.get(id),
    not(id.in(executed)),
    executed' = executed.union(Set(id)),
    executedAt' = executedAt.put(id, now),
    auditLen' = auditLen + 1,
    records' = records,
    consumed' = consumed,
    now' = now,
    creds' = creds,
    boundIdentity' = boundIdentity,
    boundDevice' = boundDevice,
    policy' = policy,
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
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
    enrollWindowOpen' = enrollWindowOpen,
    bootstrapOpen' = bootstrapOpen,
    sealed' = sealed,
    challengeOf' = challengeOf,
    expiresOf' = expiresOf,
    approvedChallenge' = approvedChallenge,
    approvedBy' = approvedBy,
    approvedDevice' = approvedDevice,
    approvals' = approvals,
    executedAt' = executedAt,
    enrolledVia' = enrolledVia,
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
    enrollWindowOpen' = false,
    bootstrapOpen' = false,
    sealed' = false,
    challengeOf' = Map(),
    expiresOf' = Map(),
    approvedChallenge' = Map(),
    approvedBy' = Map(),
    approvedDevice' = Map(),
    approvals' = Map(),
    executedAt' = Map(),
    enrolledVia' = Map(),
    prevConsumed' = Set(),
    prevAuditLen' = 0,
  }

  action step = any {
    nondet id = oneOf(IDS)
    nondet h = oneOf(HASHES)
    submit(id, h),
    nondet id = oneOf(IDS)
    nondet c = oneOf(CRED_IDS)
    nondet h = oneOf(HASHES)
    nondet device = oneOf(DEVICES)
    approve(id, c, h, device),
    nondet id = oneOf(IDS)
    deny(id),
    nondet id = oneOf(IDS)
    expire(id),
    nondet id = oneOf(IDS)
    execute(id),
    nondet identity = oneOf(IDENTITIES)
    authorize(identity),
    nondet c = oneOf(CRED_IDS)
    nondet identity = oneOf(IDENTITIES)
    nondet device = oneOf(DEVICES)
    nondet origin = oneOf(ORIGINS)
    enroll(c, identity, device, origin),
    openEnrollWindow,
    closeEnrollWindow,
    bootstrapBegin,
    bootstrapClaim,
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
    approvedChallenge.keys().forall(id =>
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

  // SPEC §5 S4: expiry. Nothing executes after its deadline.
  val inv_s4 =
    executed.forall(id => id.in(executedAt.keys()))
    and executedAt.keys().forall(id =>
      id.in(expiresOf.keys())
      and executedAt.get(id) <= expiresOf.get(id))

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
  // bootstrap window.
  val inv_s7 =
    creds.forall(c =>
      c.in(enrolledVia.keys())
      and (enrolledVia.get(c) == "console-open"
           or enrolledVia.get(c) == "bootstrap-open"))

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

  // -------------------------------------------------- witness runs (quint test)
  // Not invariants: executable traces that show the safe states are reachable,
  // so the invariant checks above are not vacuous.

  run happyPathTest =
    init
      .then(openEnrollWindow)
      .then(enroll("c1", "alice", "d1", "console"))
      .then(authorize("alice"))
      .then(submit(0, "h0"))
      .then(approve(0, "c1", "h0", "d1"))
      .then(execute(0))
      .expect(executed == Set(0))
      .expect(records.get(0) == "consumed")

  run bootstrapPathTest =
    init
      .then(bootstrapBegin)
      .then(bootstrapClaim)
      .then(bootstrapEnroll("c1", "alice", "d1"))
      .then(authorize("alice"))
      .then(submit(0, "h0"))
      .then(approve(0, "c1", "h0", "d1"))
      .then(execute(0))
      .expect(sealed)
      .expect(not(bootstrapOpen))
      .expect(executed == Set(0))

  run expiryPathTest =
    init
      .then(submit(0, "h0"))
      .then(tick)
      .then(tick)
      .then(tick)
      .then(tick)
      .then(expire(0))
      .expect(records.get(0) == "expired")

  run denialPathTest =
    init
      .then(submit(0, "h0"))
      .then(deny(0))
      .expect(records.get(0) == "denied")
}
