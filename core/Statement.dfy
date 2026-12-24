// tsapprove — the approval statement: canonical encoding, decoding, rendering.
//
// Property P1 (SPEC.md §7):
//   Encode is injective;
//   Decode(Encode(s)) == Some(s) for every well-formed statement;
//   Decode(b) == Some(s)  ==>  Encode(s) == b   (rejects malformed and non-canonical bytes).
//
// Bytes are modelled as seq<nat>. The Go boundary only ever hands us values 0..255
// (a []byte), and the model treats them as opaque byte values: nothing here depends
// on their range except the arithmetic in U32/GetU32, which is proved for the
// canonical encoding.

module Statement {

  datatype Maybe<T> = Some(v: T) | None

  // "tsapprove/v1\0"
  const SEP: seq<nat> := [116, 115, 97, 112, 112, 114, 111, 118, 101, 47, 118, 49, 0]
  // "tsapprove/challenge/v1\0"
  const CHALLENGE_SEP: seq<nat> :=
    [116, 115, 97, 112, 112, 114, 111, 118, 101, 47, 99, 104, 97, 108, 108, 101, 110,
     103, 101, 47, 118, 49, 0]

  datatype Statement = Statement(
    hostStableId: seq<nat>,      // 32 bytes
    approvalId: seq<nat>,        // 16 bytes
    nonce: seq<nat>,             // 16 bytes
    issuedAt: nat,               // < 2^64
    expiresAt: nat,              // < 2^64
    requesterUid: nat,           // < 2^32
    argv: seq<seq<nat>>,
    cwd: seq<nat>,
    env: seq<(seq<nat>, seq<nat>)>,
    reason: seq<nat>
  )

  // ---------------------------------------------------------------- integers

  function U32(v: nat): seq<nat> {
    [(v / 0x1000000) % 0x100,
     (v / 0x10000) % 0x100,
     (v / 0x100) % 0x100,
     v % 0x100]
  }

  function GetU32(b: seq<nat>): Maybe<(nat, seq<nat>)> {
    if |b| < 4 then None else
      Some((b[0] * 0x1000000 + b[1] * 0x10000 + b[2] * 0x100 + b[3], b[4..]))
  }

  lemma Arith32(v: nat)
    requires v < 0x100000000
    ensures (v / 0x1000000) * 0x1000000
          + (v / 0x10000 % 0x100) * 0x10000
          + (v / 0x100 % 0x100) * 0x100
          + v % 0x100 == v
  {
    var a := v / 0x1000000;
    var b := (v / 0x10000) % 0x100;
    var c := (v / 0x100) % 0x100;
    var d := v % 0x100;
    assert v == (v / 0x100) * 0x100 + d;
    assert v / 0x100 == (v / 0x10000) * 0x100 + c;
    assert v / 0x10000 == a * 0x100 + b;
    assert v == (a * 0x100 + b) * 0x10000 + c * 0x100 + d;
    assert (a * 0x100 + b) * 0x10000 == a * 0x1000000 + b * 0x10000;
  }

  lemma GetU32U32(v: nat, rest: seq<nat>)
    requires v < 0x100000000
    ensures GetU32(U32(v) + rest) == Some((v, rest))
  {
    var e := U32(v);
    assert |e| == 4;
    assert |e + rest| == 4 + |rest|;
    assert (e + rest)[0] == e[0];
    assert (e + rest)[1] == e[1];
    assert (e + rest)[2] == e[2];
    assert (e + rest)[3] == e[3];
    assert (e + rest)[4..] == rest;
    Arith32(v);
  }

  function U64(v: nat): seq<nat> {
    U32(v / 0x100000000) + U32(v % 0x100000000)
  }

  function GetU64(b: seq<nat>): Maybe<(nat, seq<nat>)> {
    var hi := GetU32(b);
    if hi.None? then None
    else
      var lo := GetU32(hi.v.1);
      if lo.None? then None
      else Some((hi.v.0 * 0x100000000 + lo.v.0, lo.v.1))
  }

  lemma GetU64U64(v: nat, rest: seq<nat>)
    requires v < 0x10000000000000000
    ensures GetU64(U64(v) + rest) == Some((v, rest))
  {
    var hi := v / 0x100000000;
    var lo := v % 0x100000000;
    assert hi < 0x100000000 && lo < 0x100000000;
    assert U64(v) + rest == U32(hi) + (U32(lo) + rest);
    GetU32U32(hi, U32(lo) + rest);
    GetU32U32(lo, rest);
    assert hi * 0x100000000 + lo == v;
  }

  // ---------------------------------------------------------- length-prefixed

  function PutBytes(b: seq<nat>): seq<nat> {
    U32(|b|) + b
  }

  function GetBytes(b: seq<nat>): Maybe<(seq<nat>, seq<nat>)> {
    var n := GetU32(b);
    if n.None? then None
    else if |n.v.1| < n.v.0 then None
    else Some((n.v.1[..n.v.0], n.v.1[n.v.0..]))
  }

  lemma GetBytesPut(b: seq<nat>, rest: seq<nat>)
    requires |b| < 0x100000000
    ensures GetBytes(PutBytes(b) + rest) == Some((b, rest))
  {
    var e := U32(|b|);
    assert PutBytes(b) + rest == e + (b + rest);
    GetU32U32(|b|, b + rest);
    assert |b + rest| >= |b|;
    assert (b + rest)[..|b|] == b;
    assert (b + rest)[|b|..] == rest;
  }

  function Fixed(b: seq<nat>, n: nat): Maybe<(seq<nat>, seq<nat>)> {
    if |b| < n then None else Some((b[..n], b[n..]))
  }

  lemma GetFixed(f: seq<nat>, rest: seq<nat>, n: nat)
    requires |f| == n
    ensures Fixed(f + rest, n) == Some((f, rest))
  {
    assert (f + rest)[..n] == f;
    assert (f + rest)[n..] == rest;
  }

  // ------------------------------------------------------------ list bounds
  // Quantifier-free bounds: the SMT solver handles these far better than
  // `forall x :: x in xs ==> ...` in a precondition.

  function MaxBlob(xs: seq<seq<nat>>): nat {
    if |xs| == 0 then 0
    else if |xs[0]| > MaxBlob(xs[1..]) then |xs[0]| else MaxBlob(xs[1..])
  }

  lemma MaxBlobBound(xs: seq<seq<nat>>, x: seq<nat>)
    requires x in xs
    ensures |x| <= MaxBlob(xs)
  {
    if xs[0] == x {
    } else {
      MaxBlobBound(xs[1..], x);
    }
  }

  lemma MaxBlobTail(xs: seq<seq<nat>>)
    requires |xs| > 0
    ensures MaxBlob(xs[1..]) <= MaxBlob(xs)
  {
  }

  function MaxPair(ps: seq<(seq<nat>, seq<nat>)>): nat {
    if |ps| == 0 then 0
    else
      var m := if |ps[0].0| > |ps[0].1| then |ps[0].0| else |ps[0].1|;
      if m > MaxPair(ps[1..]) then m else MaxPair(ps[1..])
  }

  lemma MaxPairBound(ps: seq<(seq<nat>, seq<nat>)>, p: (seq<nat>, seq<nat>))
    requires p in ps
    ensures |p.0| <= MaxPair(ps) && |p.1| <= MaxPair(ps)
  {
    if ps[0] == p {
    } else {
      MaxPairBound(ps[1..], p);
    }
  }

  lemma MaxPairTail(ps: seq<(seq<nat>, seq<nat>)>)
    requires |ps| > 0
    ensures MaxPair(ps[1..]) <= MaxPair(ps)
  {
  }

  lemma Assoc4<T>(a: seq<T>, b: seq<T>, c: seq<T>, d: seq<T>)
    ensures ((a + b) + c) + d == a + (b + (c + d))
  {
  }

  // ------------------------------------------------------------ lists of blobs

  function PutBlobs(xs: seq<seq<nat>>): seq<nat> {
    if |xs| == 0 then [] else PutBytes(xs[0]) + PutBlobs(xs[1..])
  }

  function PutList(xs: seq<seq<nat>>): seq<nat> {
    U32(|xs|) + PutBlobs(xs)
  }

  function GetListN(b: seq<nat>, n: nat): Maybe<(seq<seq<nat>>, seq<nat>)> {
    if n == 0 then Some(([], b))
    else
      var g := GetBytes(b);
      if g.None? then None
      else
        var x := g.v.0;
        var r := g.v.1;
        var t := GetListN(r, n - 1);
        if t.None? then None else Some(([x] + t.v.0, t.v.1))
  }

  function GetList(b: seq<nat>): Maybe<(seq<seq<nat>>, seq<nat>)> {
    var n := GetU32(b);
    if n.None? then None else GetListN(n.v.1, n.v.0)
  }

  lemma GetListNPut(xs: seq<seq<nat>>, rest: seq<nat>)
    requires |xs| < 0x100000000
    requires MaxBlob(xs) < 0x100000000
    ensures GetListN(PutBlobs(xs) + rest, |xs|) == Some((xs, rest))
  {
    if |xs| == 0 {
      assert PutBlobs(xs) == [];
      assert PutBlobs(xs) + rest == rest;
      assert GetListN(rest, 0) == Some(([], rest));
      assert xs == [];
      assert GetListN(PutBlobs(xs) + rest, |xs|) == Some((xs, rest));
    } else {
      var x := xs[0];
      var ys := xs[1..];
      assert |xs| == |ys| + 1;
      assert PutBlobs(xs) == PutBytes(x) + PutBlobs(ys);
      assert PutBlobs(xs) + rest == PutBytes(x) + (PutBlobs(ys) + rest);
      MaxBlobBound(xs, x);
      MaxBlobTail(xs);
      assert |x| <= MaxBlob(xs);
      assert |x| < 0x100000000;
      assert MaxBlob(ys) <= MaxBlob(xs);
      GetBytesPut(x, PutBlobs(ys) + rest);
      GetListNPut(ys, rest);
      var b2 := PutBlobs(xs) + rest;
      assert GetBytes(b2) == Some((x, PutBlobs(ys) + rest));
      assert GetListN(PutBlobs(ys) + rest, |xs| - 1) == Some((ys, rest));
      assert GetListN(b2, |xs|).Some?;
      assert GetListN(b2, |xs|).v == ([x] + ys, rest);
      assert [x] + ys == xs;
      assert GetListN(b2, |xs|) == Some((xs, rest));
    }
  }

  lemma GetListPut(xs: seq<seq<nat>>, rest: seq<nat>)
    requires |xs| < 0x100000000
    requires MaxBlob(xs) < 0x100000000
    ensures GetList(PutList(xs) + rest) == Some((xs, rest))
  {
    var e := U32(|xs|);
    assert PutList(xs) + rest == e + (PutBlobs(xs) + rest);
    GetU32U32(|xs|, PutBlobs(xs) + rest);
    GetListNPut(xs, rest);
  }

  // ---------------------------------------------------------- lists of pairs

  function PutPairsFlat(ps: seq<(seq<nat>, seq<nat>)>): seq<nat> {
    if |ps| == 0 then [] else PutBytes(ps[0].0) + PutBytes(ps[0].1) + PutPairsFlat(ps[1..])
  }

  function PutPairs(ps: seq<(seq<nat>, seq<nat>)>): seq<nat> {
    U32(|ps|) + PutPairsFlat(ps)
  }

  function GetPairsN(b: seq<nat>, n: nat): Maybe<(seq<(seq<nat>, seq<nat>)>, seq<nat>)> {
    if n == 0 then Some(([], b))
    else
      var gk := GetBytes(b);
      if gk.None? then None
      else
        var gv := GetBytes(gk.v.1);
        if gv.None? then None
        else
          var t := GetPairsN(gv.v.1, n - 1);
          if t.None? then None else Some(([(gk.v.0, gv.v.0)] + t.v.0, t.v.1))
  }

  function GetPairs(b: seq<nat>): Maybe<(seq<(seq<nat>, seq<nat>)>, seq<nat>)> {
    var n := GetU32(b);
    if n.None? then None else GetPairsN(n.v.1, n.v.0)
  }

  lemma GetPairsNPut(ps: seq<(seq<nat>, seq<nat>)>, rest: seq<nat>)
    requires |ps| < 0x100000000
    requires MaxPair(ps) < 0x100000000
    ensures GetPairsN(PutPairsFlat(ps) + rest, |ps|) == Some((ps, rest))
  {
    if |ps| == 0 {
      assert PutPairsFlat(ps) == [];
      assert PutPairsFlat(ps) + rest == rest;
      assert GetPairsN(rest, 0) == Some(([], rest));
      assert ps == [];
      assert GetPairsN(PutPairsFlat(ps) + rest, |ps|) == Some((ps, rest));
    } else {
      var p := ps[0];
      var ys := ps[1..];
      assert |ps| == |ys| + 1;
      assert PutPairsFlat(ps) == PutBytes(p.0) + PutBytes(p.1) + PutPairsFlat(ys);
      Assoc4(PutBytes(p.0), PutBytes(p.1), PutPairsFlat(ys), rest);
      assert PutPairsFlat(ps) + rest
           == PutBytes(p.0) + (PutBytes(p.1) + (PutPairsFlat(ys) + rest));
      MaxPairBound(ps, p);
      MaxPairTail(ps);
      assert |p.0| < 0x100000000 && |p.1| < 0x100000000;
      assert MaxPair(ys) <= MaxPair(ps);
      GetBytesPut(p.0, PutBytes(p.1) + (PutPairsFlat(ys) + rest));
      GetBytesPut(p.1, PutPairsFlat(ys) + rest);
      GetPairsNPut(ys, rest);
      var b2 := PutPairsFlat(ps) + rest;
      assert GetBytes(b2) == Some((p.0, PutBytes(p.1) + (PutPairsFlat(ys) + rest)));
      assert GetBytes(PutBytes(p.1) + (PutPairsFlat(ys) + rest)) == Some((p.1, PutPairsFlat(ys) + rest));
      assert GetPairsN(PutPairsFlat(ys) + rest, |ps| - 1) == Some((ys, rest));
      assert GetPairsN(b2, |ps|).Some?;
      assert GetPairsN(b2, |ps|).v == ([(p.0, p.1)] + ys, rest);
      assert [(p.0, p.1)] + ys == ps;
      assert GetPairsN(b2, |ps|) == Some((ps, rest));
    }
  }

  lemma GetPairsPut(ps: seq<(seq<nat>, seq<nat>)>, rest: seq<nat>)
    requires |ps| < 0x100000000
    requires MaxPair(ps) < 0x100000000
    ensures GetPairs(PutPairs(ps) + rest) == Some((ps, rest))
  {
    var e := U32(|ps|);
    assert PutPairs(ps) + rest == e + (PutPairsFlat(ps) + rest);
    GetU32U32(|ps|, PutPairsFlat(ps) + rest);
    GetPairsNPut(ps, rest);
  }

  // ---------------------------------------------------------------- validity

  predicate Valid(s: Statement) {
    |s.hostStableId| == 32 && |s.approvalId| == 16 && |s.nonce| == 16 &&
    s.issuedAt < 0x10000000000000000 && s.expiresAt < 0x10000000000000000 &&
    s.requesterUid < 0x100000000 &&
    |s.argv| < 0x100000000 && MaxBlob(s.argv) < 0x100000000 &&
    |s.cwd| < 0x100000000 &&
    |s.env| < 0x100000000 && MaxPair(s.env) < 0x100000000 &&
    |s.reason| < 0x100000000
  }

  // ---------------------------------------------------------------- encoding

  function Encode(s: Statement): seq<nat> {
    SEP + s.hostStableId + s.approvalId + s.nonce
        + U64(s.issuedAt) + U64(s.expiresAt) + U32(s.requesterUid)
        + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason)
  }

  function Decode(b: seq<nat>): Maybe<Statement> {
    if |b| < |SEP| || b[..|SEP|] != SEP then None else
    var r := b[|SEP|..];
    var h := Fixed(r, 32);
    if h.None? then None else
    var a := Fixed(h.v.1, 16);
    if a.None? then None else
    var n := Fixed(a.v.1, 16);
    if n.None? then None else
    var i := GetU64(n.v.1);
    if i.None? then None else
    var e := GetU64(i.v.1);
    if e.None? then None else
    var u := GetU32(e.v.1);
    if u.None? then None else
    var av := GetList(u.v.1);
    if av.None? then None else
    var cw := GetBytes(av.v.1);
    if cw.None? then None else
    var ev := GetPairs(cw.v.1);
    if ev.None? then None else
    var rs := GetBytes(ev.v.1);
    if rs.None? then None else
    if rs.v.1 != [] then None else
    var s := Statement(h.v.0, a.v.0, n.v.0, i.v.0, e.v.0, u.v.0,
                       av.v.0, cw.v.0, ev.v.0, rs.v.0);
    // Canonicality is structural: a parse that does not re-encode to the exact
    // input bytes (a number with leading zero bytes, a non-minimal length prefix,
    // trailing bytes) is rejected here rather than trusted.
    if Encode(s) == b then Some(s) else None
  }

  // ---------------------------------------------------------------- P1 proofs

  // The proof is a linear chain of independent steps: each assert follows from
  // the one before it, but discharging them all in a single VC overwhelms Z3
  // with the accumulated sequence equalities. Isolating assertions checks each
  // step against its predecessors, keeping every VC small (verified in ~4s).
  lemma {:isolate_assertions} DecodeEncode(s: Statement)
    requires Valid(s)
    ensures Decode(Encode(s)) == Some(s)
  {
    var b := Encode(s);
    var tail0 := s.hostStableId + s.approvalId + s.nonce
               + U64(s.issuedAt) + U64(s.expiresAt) + U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert b == SEP + tail0;
    assert |b| >= |SEP|;
    assert b[..|SEP|] == SEP;
    assert b[|SEP|..] == tail0;

    var tail1 := s.approvalId + s.nonce
               + U64(s.issuedAt) + U64(s.expiresAt) + U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail0 == s.hostStableId + tail1;
    GetFixed(s.hostStableId, tail1, 32);
    assert Fixed(tail0, 32) == Some((s.hostStableId, tail1));

    var tail2 := s.nonce
               + U64(s.issuedAt) + U64(s.expiresAt) + U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail1 == s.approvalId + tail2;
    GetFixed(s.approvalId, tail2, 16);
    assert Fixed(tail1, 16) == Some((s.approvalId, tail2));

    var tail3 := U64(s.issuedAt) + U64(s.expiresAt) + U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail2 == s.nonce + tail3;
    GetFixed(s.nonce, tail3, 16);
    assert Fixed(tail2, 16) == Some((s.nonce, tail3));

    var tail4 := U64(s.expiresAt) + U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail3 == U64(s.issuedAt) + tail4;
    GetU64U64(s.issuedAt, tail4);
    assert GetU64(tail3) == Some((s.issuedAt, tail4));

    var tail5 := U32(s.requesterUid)
               + PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail4 == U64(s.expiresAt) + tail5;
    GetU64U64(s.expiresAt, tail5);
    assert GetU64(tail4) == Some((s.expiresAt, tail5));

    var tail6 := PutList(s.argv) + PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail5 == U32(s.requesterUid) + tail6;
    GetU32U32(s.requesterUid, tail6);
    assert GetU32(tail5) == Some((s.requesterUid, tail6));

    var tail7 := PutBytes(s.cwd) + PutPairs(s.env) + PutBytes(s.reason);
    assert tail6 == PutList(s.argv) + tail7;
    GetListPut(s.argv, tail7);
    assert GetList(tail6) == Some((s.argv, tail7));

    var tail8 := PutPairs(s.env) + PutBytes(s.reason);
    assert tail7 == PutBytes(s.cwd) + tail8;
    GetBytesPut(s.cwd, tail8);
    assert GetBytes(tail7) == Some((s.cwd, tail8));

    var tail9 := PutBytes(s.reason);
    assert tail8 == PutPairs(s.env) + tail9;
    GetPairsPut(s.env, tail9);
    assert GetPairs(tail8) == Some((s.env, tail9));

    assert tail9 == PutBytes(s.reason) + [];
    GetBytesPut(s.reason, []);
    assert GetBytes(tail9) == Some((s.reason, []));
    assert Valid(s) && Encode(s) == b;
    assert Decode(b) == Some(s);
  }

  // Canonicality: any input that decodes must re-encode to exactly itself.
  lemma EncodeDecode(b: seq<nat>, s: Statement)
    requires Decode(b) == Some(s)
    ensures Encode(s) == b
  {
  }

  // Injectivity follows from round-trip: if Encode(s1) == Encode(s2) then
  // Decode(Encode(s1)) == Decode(Encode(s2)), so Some(s1) == Some(s2).
  lemma EncodeInjective(s1: Statement, s2: Statement)
    requires Valid(s1) && Valid(s2)
    requires Encode(s1) == Encode(s2)
    ensures s1 == s2
  {
    DecodeEncode(s1);
    DecodeEncode(s2);
  }

  // ------------------------------------------------------- challenge binding

  function ChallengeInput(s: Statement): seq<nat> {
    CHALLENGE_SEP + Encode(s)
  }

  lemma ConcatCancelLeft<T>(a: seq<T>, b: seq<T>, c: seq<T>)
    requires a + b == a + c
    ensures b == c
  {
    assert |b| == |c|;
    forall i | 0 <= i < |b|
      ensures b[i] == c[i]
    {
      assert (a + b)[|a| + i] == b[i];
      assert (a + c)[|a| + i] == c[i];
    }
  }

  // S2/P1: two statements with the same challenge preimage are the same statement.
  // SHA-256 collision resistance (in the TCB) lifts this to the challenge itself.
  lemma ChallengeInputInjective(s1: Statement, s2: Statement)
    requires Valid(s1) && Valid(s2)
    requires ChallengeInput(s1) == ChallengeInput(s2)
    ensures s1 == s2
  {
    ConcatCancelLeft(CHALLENGE_SEP, Encode(s1), Encode(s2));
    EncodeInjective(s1, s2);
  }

  // ---------------------------------------------------------------- rendering

  const HEX: string := "0123456789abcdef"
  const DIGITS: string := "0123456789"

  function HexDigit(d: nat): char
    requires d < 16
  {
    HEX[d]
  }

  function Hex2(c: nat): string {
    [HexDigit((c / 16) % 16), HexDigit(c % 16)]
  }

  function Hex(bytes: seq<nat>): string {
    if |bytes| == 0 then "" else Hex2(bytes[0]) + Hex(bytes[1..])
  }

  // Unambiguous rendering: a newline, backslash or control byte inside a field is
  // escaped, so the operator can see exactly where every argument begins and ends.
  function Escape(bytes: seq<nat>): string {
    if |bytes| == 0 then ""
    else
      var c := bytes[0];
      var rest := Escape(bytes[1..]);
      if c == 0x0a then "\\n" + rest
      else if c == 0x0d then "\\r" + rest
      else if c == 0x09 then "\\t" + rest
      else if c == 0x5c then "\\\\" + rest
      else if c < 0x20 || c >= 0x7f then "\\x" + Hex2(c) + rest
      else [c as char] + rest
  }

  function RenderArgv(argv: seq<seq<nat>>): string {
    if |argv| == 0 then ""
    else "argv: " + Escape(argv[0]) + "\n" + RenderArgv(argv[1..])
  }

  function RenderEnv(env: seq<(seq<nat>, seq<nat>)>): string {
    if |env| == 0 then ""
    else "env: " + Escape(env[0].0) + "=" + Escape(env[0].1) + "\n" + RenderEnv(env[1..])
  }

  function IntStr(n: nat): string {
    if n < 10 then [DIGITS[n]] else IntStr(n / 10) + [DIGITS[n % 10]]
  }

  function Render(s: Statement): string {
    "host: " + Hex(s.hostStableId) + "\n" +
    "approval: " + Hex(s.approvalId) + "\n" +
    "requester-uid: " + IntStr(s.requesterUid) + "\n" +
    "issued-at: " + IntStr(s.issuedAt) + "\n" +
    "expires-at: " + IntStr(s.expiresAt) + "\n" +
    "cwd: " + Escape(s.cwd) + "\n" +
    RenderArgv(s.argv) +
    RenderEnv(s.env) +
    "reason: " + Escape(s.reason) + "\n"
  }
}
