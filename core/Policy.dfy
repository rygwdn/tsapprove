// tsapprove — admission policy: who may reach the approval page.
//
// Property P3 (SPEC.md §7): Authorize(peer, policy) is a total function of its
// inputs; denial is the default.
//
// The two gates are deliberately unequal (SPEC.md §1): the tailnet ACL decides
// who can connect at all (enforced by WireGuard, not modelled here), and this
// policy decides whether a connected peer may act.  It mirrors SPEC.md §2:
//   - self-connections are rejected (a local process would look like the owner);
//   - routed traffic is rejected (the identity would be the router's, not the
//     human's);
//   - the peer must carry the app capability role the grant hands out;
//   - admission is by device allowlist, then identity, then tag.

module Policy {

  datatype Role = Role(name: string) | NoRole

  // Normalised from LocalClient().WhoIs() (SPEC.md §2 "Per-connection identity").
  datatype Peer = Peer(
    loginName: string,
    stableId: string,
    tags: set<string>,
    role: Role,
    isSelf: bool,
    isRouted: bool
  )

  // The local policy: the capability role required, and the principals allowed.
  datatype Policy = Policy(
    requiredRole: string,
    identities: set<string>,   // users or groups named in the tailnet grant
    tags: set<string>,         // tagged devices
    devices: set<string>       // node stable IDs (per-device allowlist)
  )

  datatype Rejection =
    | SelfConnection
    | RoutedTraffic
    | MissingCapability
    | NotAdmitted

  datatype AuthResult = Admitted | Denied(kind: Rejection)

  function HasRole(p: Peer, pol: Policy): bool {
    p.role == Role(pol.requiredRole)
  }

  function MatchesPrincipal(p: Peer, pol: Policy): bool {
    p.stableId in pol.devices ||
    p.loginName in pol.identities ||
    (exists t :: t in p.tags && t in pol.tags)
  }

  // Total: every input yields Admitted or Denied.  The order of checks is the
  // order of distrust: structural rejections first, then capability, then
  // principal.
  function Authorize(p: Peer, pol: Policy): AuthResult {
    if p.isSelf then Denied(SelfConnection)
    else if p.isRouted then Denied(RoutedTraffic)
    else if !HasRole(p, pol) then Denied(MissingCapability)
    else if MatchesPrincipal(p, pol) then Admitted
    else Denied(NotAdmitted)
  }

  // P3: totality, stated as the exhaustive case split (the function terminates
  // because every recursive path is structural; here there is no recursion).
  lemma AuthorizeTotal(p: Peer, pol: Policy)
    ensures Authorize(p, pol) == Admitted || Authorize(p, pol).Denied?
  {
  }

  // P3: admission implies every gate passed.
  lemma AuthorizeSound(p: Peer, pol: Policy)
    ensures Authorize(p, pol) == Admitted ==>
      (!p.isSelf && !p.isRouted && HasRole(p, pol) && MatchesPrincipal(p, pol))
  {
  }

  // SPEC.md §2: a self-connection is never admitted, whatever the policy.
  lemma SelfNeverAdmitted(p: Peer, pol: Policy)
    requires p.isSelf
    ensures Authorize(p, pol) != Admitted
  {
  }

  // SPEC.md §2: routed traffic is never admitted.
  lemma RoutedNeverAdmitted(p: Peer, pol: Policy)
    requires !p.isSelf && p.isRouted
    ensures Authorize(p, pol) != Admitted
  {
  }

  // The capability is the first gate after the structural checks: without the
  // required role nothing else matters.
  lemma NoRoleNeverAdmitted(p: Peer, pol: Policy)
    requires !p.isSelf && !p.isRouted && !HasRole(p, pol)
    ensures Authorize(p, pol) != Admitted
  {
  }

  // P3 "denial is the default": an empty policy admits nobody.
  lemma EmptyPolicyDeniesAll(p: Peer)
    ensures Authorize(p, Policy("approver", {}, {}, {})) != Admitted
  {
  }
}
