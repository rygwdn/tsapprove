// tsapprove — the approval state machine: decide, consume, and the safety
// properties of SPEC.md §5.
//
// Properties (SPEC.md §7):
//   P2  Decide returns Execute only when the approval is valid, unexpired,
//       unused, bound to this statement, and from an admitted credential.
//   P4  `consumed` is monotone; Consume is idempotent on already-consumed ids.
//   S1  No execution without approval (an Execute decision implies a pending,
//       approved record).
//   S4  No execution at now > expires_at.
//   S5  Authority: the credential is registered and bound BOTH to the
//       identity presented AND to the device it was enrolled from: the
//       (identity, device) pair is granted as a pair and required as a pair
//       (no broad OR grants).
//
// The model mirrors spec/tsapprove.qnt: ids, challenges, identities and
// devices are opaque byte strings (seq<nat>) so this module composes with
// Statement.dfy.

module State {

  datatype Status = Pending | Consumed | Denied | Expired

  // A pending record: the statement challenge it is bound to, its deadline,
  // and where it is in the lifecycle.
  datatype Record = Record(challenge: seq<nat>, expiresAt: nat, status: Status)

  // The pair a credential is bound to at enrollment (SPEC.md §4 step 3,
  // `bound_identity` + `bound_device`).
  datatype Principal = Principal(user: seq<nat>, device: seq<nat>)

  // records: id -> Record.  creds: credential id -> the (identity, device)
  // pair bound at enrollment.
  datatype Store = Store(records: map<seq<nat>, Record>, creds: map<seq<nat>, Principal>)

  // Why a decision was refused, in the order Decide checks them
  // (SPEC.md §4 step 5).
  datatype Rejection =
    | NoSuchPending
    | AlreadyConsumed
    | AlreadyDenied
    | ExpiredRecord
    | UnknownCredential
    | IdentityMismatch
    | DeviceMismatch
    | ChallengeMismatch

  datatype Decision = Execute | Reject(kind: Rejection)

  // ------------------------------------------------------------- Decide (P2)

  function Decide(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                  device: seq<nat>, presentedChallenge: seq<nat>, now: nat): Decision
  {
    if id !in s.records then Reject(NoSuchPending)
    else
      var r := s.records[id];
      match r.status
      case Consumed => Reject(AlreadyConsumed)
      case Denied => Reject(AlreadyDenied)
      case Expired => Reject(ExpiredRecord)
      case Pending =>
        if now > r.expiresAt then Reject(ExpiredRecord)
        else if credId !in s.creds then Reject(UnknownCredential)
        else if s.creds[credId].user != identity then Reject(IdentityMismatch)
        else if s.creds[credId].device != device then Reject(DeviceMismatch)
        else if presentedChallenge != r.challenge then Reject(ChallengeMismatch)
        else Execute
  }

  // P2/S1/S5: Execute implies every precondition, in one conjunction.
  lemma DecideExecuteSound(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                           device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    ensures Decide(s, id, credId, identity, device, presentedChallenge, now) == Execute ==>
      (id in s.records &&
       s.records[id].status == Pending &&
       now <= s.records[id].expiresAt &&
       credId in s.creds &&
       s.creds[credId].user == identity &&
       s.creds[credId].device == device &&
       presentedChallenge == s.records[id].challenge)
  {
  }

  // S4: a record past its deadline can never execute.
  lemma ExpiredNeverExecutes(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                             device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    requires id in s.records && now > s.records[id].expiresAt
    ensures Decide(s, id, credId, identity, device, presentedChallenge, now) != Execute
  {
  }

  // Deny by default: an unknown id can never execute.
  lemma UnknownNeverExecutes(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                             device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    requires id !in s.records
    ensures Decide(s, id, credId, identity, device, presentedChallenge, now) != Execute
  {
  }

  // S2: an approval for one challenge cannot authorise a record bound to a
  // different one.
  lemma ChallengeBinding(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                         device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    requires id in s.records
    requires presentedChallenge != s.records[id].challenge
    ensures Decide(s, id, credId, identity, device, presentedChallenge, now) != Execute
  {
  }

  // S5 (pair half): a credential used from a device other than the one it was
  // enrolled from can never execute.
  lemma DeviceBinding(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                      device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    requires credId in s.creds
    requires s.creds[credId].device != device
    ensures Decide(s, id, credId, identity, device, presentedChallenge, now) != Execute
  {
  }

  // ------------------------------------------------------------ Consume (P4)

  // Mark a pending record consumed.  Only a Pending record changes; any other
  // state (including Consumed) is left exactly as it was, which is what makes
  // Consume idempotent.
  function Consume(s: Store, id: seq<nat>): Store {
    if id in s.records && s.records[id].status == Pending
    then Store(s.records[id := Record(s.records[id].challenge,
                                     s.records[id].expiresAt, Consumed)], s.creds)
    else s
  }

  lemma ConsumeIdempotent(s: Store, id: seq<nat>)
    ensures Consume(Consume(s, id), id) == Consume(s, id)
  {
  }

  // P4: no key is added or removed.
  lemma ConsumeKeys(s: Store, id: seq<nat>)
    ensures Consume(s, id).records.Keys == s.records.Keys
  {
  }

  // P4: an already-consumed id stays consumed.
  lemma ConsumeMonotone(s: Store, id: seq<nat>)
    ensures forall k :: k in s.records && s.records[k].status == Consumed ==>
      k in Consume(s, id).records && Consume(s, id).records[k].status == Consumed
  {
  }

  // P4: Consume touches at most the target record.
  lemma ConsumeOnlyTarget(s: Store, id: seq<nat>)
    ensures forall k :: k in s.records && k != id ==> Consume(s, id).records[k] == s.records[k]
  {
  }

  // S1/S3: an Execute decision lets Consume mark exactly that record consumed,
  // and nothing else changes.
  lemma ExecuteThenConsume(s: Store, id: seq<nat>, credId: seq<nat>, identity: seq<nat>,
                           device: seq<nat>, presentedChallenge: seq<nat>, now: nat)
    requires Decide(s, id, credId, identity, device, presentedChallenge, now) == Execute
    ensures id in Consume(s, id).records
    ensures Consume(s, id).records[id].status == Consumed
    ensures Consume(s, id).records.Keys == s.records.Keys
    ensures Consume(s, id).creds == s.creds
  {
    DecideExecuteSound(s, id, credId, identity, device, presentedChallenge, now);
  }
}
