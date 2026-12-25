#!/usr/bin/env python3
"""Regenerate spec/mutants/*.qnt from the updated base model.

Each mutant is the base model minus the witness-run section, with exactly one
deliberate bug applied inside a specific action block (some bugs need two
lines: a guard AND the shadow bookkeeping that would expose it). Then each
mutant is checked with the Quint simulator and must VIOLATE its paired
invariant.

TSA-07 mutant classes:
  forged claim      mut_claim_forged  (wrong bootstrap key accepted)
  replayed claim    mut_claim_replay  (a second claim overwrites the first)
  expired claim     mut_claim_expired (claim accepted past the window deadline)
  skipped claim     mut_claim_skipped (enroll a pair that never claimed)
  wrong challenge   mut_s2            (assertion over another record's challenge)
  replayed decision mut_replay        (re-approve: pending guard + token spend)
  expiry-before-    mut_spawn_deadline(execute past the spawn deadline, within
  spawn                               the record deadline)
  audit failure     mut_audit_decision / mut_audit / mut_audit_exec
  forged principal  mut_ui_window / mut_ui_bootstrap / mut_spawn_root
                    (UI or requester performing a root-only action)
  wrong executable  mut_exec_ref      (spawn something the statement did not name)
"""
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = (ROOT / "spec/tsapprove.qnt").read_text()
Q = shutil.which("quint")
if not Q:
    raise SystemExit("quint is required on PATH; install the Quint CLI first")

WITNESS = "  // -------------------------------------------------- witness runs (quint test)"
stripped = BASE[: BASE.index(WITNESS)].rstrip() + "\n}\n"


def block(text, name):
    """Return (start, end) span of `action name ... }` in text."""
    m = re.search(rf"^  action {name}\b", text, re.M)
    if not m:
        raise SystemExit(f"action {name} not found")
    start = m.start()
    # closing brace of the all { ... } at two-space indent
    end = text.index("\n  }\n", start) + len("\n  }\n")
    return start, end


def mutate(text, action, old, new=None, remove=True, occurrence=1):
    s, e = block(text, action)
    seg = text[s:e]
    idx = -1
    for _ in range(occurrence):
        idx = seg.index(old, idx + 1)
    if remove:
        # drop the whole line
        line_start = seg.rindex("\n", 0, idx) + 1
        line_end = seg.index("\n", idx)
        seg = seg[:line_start] + seg[line_end + 1:]
    else:
        seg = seg[:idx] + new + seg[idx + len(old):]
    return text[:s] + seg + text[e:]


mutants = {
    # --- S1..S10 regression mutants (guards moved by the TSA-07 model split)
    "mut_s1.qnt":        ("inv_s1", lambda t: mutate(t, "approve", "approvedChallenge' = approvedChallenge.put(id, verifiedChallenge.get(id)),", "approvedChallenge' = approvedChallenge," , remove=False)),
    "mut_s2.qnt":        ("inv_s2", lambda t: mutate(t, "verifyAssertion", 'h == challengeOf.get(id),')),
    "mut_s3.qnt":        ("inv_s3", lambda t: mutate(t, "approve", "approvals' = approvals.put(id, 1 + (if (id.in(approvals.keys())) approvals.get(id) else 0)),", "approvals' = approvals.put(id, 2 + (if (id.in(approvals.keys())) approvals.get(id) else 0)),", remove=False)),
    "mut_s4.qnt":        ("inv_s4", lambda t: mutate(t, "execute", 'now <= expiresOf.get(id),')),
    "mut_s5.qnt":        ("inv_s5", lambda t: mutate(t, "approve", 'boundIdentity.get(verifiedBy.get(id)).in(policy),')),
    "mut_s6.qnt":        ("inv_s6", lambda t: mutate(mutate(t, "deny", 'records.get(id) == "pending",'),
                                                        "deny", "consumed' = consumed,", "consumed' = consumed.exclude(Set(id)),", remove=False)),
    "mut_audit.qnt":     ("inv_audit_append", lambda t: mutate(t, "deny", "auditLen' = auditLen + 1,", "auditLen' = auditLen - 1,", remove=False)),
    "mut_s7_window.qnt": ("inv_s7", lambda t: mutate(t, "enroll", "    enrollWindowOpen,\n", "    ", remove=False)),
    "mut_s7_console.qnt":("inv_s7", lambda t: mutate(t, "enroll", 'origin == "console",')),
    "mut_s8.qnt":        ("inv_s8", lambda t: mutate(t, "enroll", "boundDevice' = boundDevice.put(c, device),", "boundDevice' = boundDevice,", remove=False)),
    "mut_s9.qnt":        ("inv_s9", lambda t: mutate(t, "verifyAssertion", "boundDevice.get(c) == device,")),
    "mut_s10.qnt":       ("inv_s10", lambda t: mutate(t, "bootstrapEnroll", "creds' = Set(c),", "creds' = creds,", remove=False)),
    # --- TSA-07: forged / replayed / expired / skipped bootstrap claims
    "mut_claim_forged.qnt":  ("inv_claim", lambda t: mutate(t, "bootstrapClaim", "key == bootstrapKey,")),
    "mut_claim_replay.qnt":  ("inv_claim", lambda t: mutate(t, "bootstrapClaim", 'claimIdentity == "",')),
    "mut_claim_expired.qnt": ("inv_claim", lambda t: mutate(t, "bootstrapClaim", "now <= bootstrapExpires,")),
    "mut_claim_skipped.qnt": ("inv_claim", lambda t: mutate(t, "bootstrapEnroll", "claimIdentity == identity,")),
    # --- TSA-07: replayed decision (pending guard AND token spend dropped)
    "mut_replay.qnt":        ("inv_s3", lambda t: mutate(
        mutate(t, "approve", 'records.get(id) == "pending",'),
        "approve", "liveVerify' = liveVerify.exclude(Set(id)),", "liveVerify' = liveVerify,", remove=False)),
    # --- TSA-07: expiry-before-spawn (execute inside the record deadline
    #     but past the spawn deadline stamped at approval)
    "mut_spawn_deadline.qnt": ("inv_s4", lambda t: mutate(t, "execute", "now <= spawnDeadlineOf.get(id),")),
    # --- TSA-07: audit failures
    "mut_audit_decision.qnt": ("inv_audit_decision", lambda t: mutate(
        t, "approve", "audited' = audited.union(Set(id)),", "audited' = audited,", remove=False)),
    "mut_audit_exec.qnt":     ("inv_audit_decision", lambda t: mutate(t, "execute", "spawnAudited' = spawnAudited.union(Set(id)),", "spawnAudited' = spawnAudited,", remove=False)),
    # --- TSA-07: forged principals (root-only actions by UI or requester)
    "mut_ui_window.qnt":    ("inv_s7", lambda t: mutate(t, "openEnrollWindow", 'by == "root",')),
    "mut_ui_bootstrap.qnt": ("inv_claim", lambda t: mutate(t, "bootstrapBegin", 'by == "root",')),
    "mut_spawn_root.qnt":   ("inv_spawn_root", lambda t: mutate(t, "execute", 'by == "root",')),
    # --- TSA-07: the spawned executable is not the approved one
    "mut_exec_ref.qnt":     ("inv_exec_ref", lambda t: mutate(t, "execute", "exe == execRefOf.get(id),")),
}

bounds = {
    "mut_s1.qnt": "--max-steps=16 --max-samples=50000",
    "mut_s3.qnt": "--max-steps=12 --max-samples=5000",
    "mut_s4.qnt": "--max-steps=24 --max-samples=100000",
    "mut_s6.qnt": "--max-steps=12 --max-samples=5000",
    "mut_s10.qnt": "--max-steps=10 --max-samples=20000",
    # The verification/decision split needs the full enroll->authorize->submit
    # ->verify chain before the mutated action can fire.
    "mut_s2.qnt": "--max-steps=16 --max-samples=50000",
    "mut_s5.qnt": "--max-steps=16 --max-samples=50000",
    "mut_s9.qnt": "--max-steps=16 --max-samples=50000",
    "mut_replay.qnt": "--max-steps=16 --max-samples=50000",
    "mut_spawn_deadline.qnt": "--max-steps=16 --max-samples=50000",
    "mut_audit_decision.qnt": "--max-steps=16 --max-samples=50000",
    "mut_audit_exec.qnt": "--max-steps=16 --max-samples=50000",
    "mut_spawn_root.qnt": "--max-steps=16 --max-samples=50000",
    "mut_exec_ref.qnt": "--max-steps=16 --max-samples=50000",
    "mut_ui_window.qnt": "--max-steps=10 --max-samples=5000",
    "mut_ui_bootstrap.qnt": "--max-steps=10 --max-samples=5000",
    "mut_claim_forged.qnt": "--max-steps=10 --max-samples=20000",
    "mut_claim_replay.qnt": "--max-steps=10 --max-samples=20000",
    "mut_claim_expired.qnt": "--max-steps=12 --max-samples=50000",
    "mut_claim_skipped.qnt": "--max-steps=10 --max-samples=50000",
}
default_bounds = "--max-steps=8 --max-samples=200"

failures = []
for fname, (invariant, fn) in mutants.items():
    out = ROOT / "spec/mutants" / fname
    mutated = fn(stripped)
    if mutated == stripped:
        failures.append(f"{fname}: mutation was a no-op")
        continue
    out.write_text(mutated)
    b = bounds.get(fname, default_bounds)
    cmd = [Q, "run", "--main=tsapprove", f"--invariant={invariant}", *b.split(), f"spec/mutants/{fname}"]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
    violated = "[violation]" in r.stdout and f"❌ {invariant}" in r.stdout
    status = "VIOLATED (good)" if violated else ("CLI ERROR" if r.returncode != 0 else "NO VIOLATION (bad)")
    print(f"{fname:28s} {invariant:20s} {status}")
    if not violated:
        failures.append(f"{fname} (exit {r.returncode}): {r.stdout[-800:]} {r.stderr[-800:]}")

if failures:
    print("\nFAILURES:")
    for f in failures:
        print(" ", f)
    sys.exit(1)
print("\nall mutants violate their paired invariant")
