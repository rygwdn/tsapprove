#!/usr/bin/env python3
"""Regenerate spec/mutants/*.qnt from the updated base model.

Each mutant is the base model minus the witness-run section, with exactly one
deliberate bug applied inside a specific action block. Then each mutant is
checked with the Quint simulator and must VIOLATE its paired invariant.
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
    "mut_s1.qnt":        ("inv_s1", lambda t: mutate(t, "execute", 'records.get(id) == "consumed",')),
    "mut_s2.qnt":        ("inv_s2", lambda t: mutate(t, "approve", 'h == challengeOf.get(id),')),
    "mut_s3.qnt":        ("inv_s3", lambda t: mutate(t, "approve", 'records.get(id) == "pending",')),
    "mut_s4.qnt":        ("inv_s4", lambda t: mutate(t, "execute", 'now <= expiresOf.get(id),')),
    "mut_s5.qnt":        ("inv_s5", lambda t: mutate(t, "approve", 'boundIdentity.get(c).in(policy),')),
    "mut_s6.qnt":        ("inv_s6", lambda t: mutate(mutate(t, "deny", 'records.get(id) == "pending",'),
                                                        "deny", "consumed' = consumed,", "consumed' = consumed.exclude(Set(id)),", remove=False)),
    "mut_audit.qnt":     ("inv_audit_append", lambda t: mutate(t, "deny", "auditLen' = auditLen + 1,", "auditLen' = auditLen - 1,", remove=False)),
    "mut_s7_window.qnt": ("inv_s7", lambda t: mutate(t, "enroll", "    enrollWindowOpen,\n", "    ", remove=False)),
    "mut_s7_console.qnt":("inv_s7", lambda t: mutate(t, "enroll", 'origin == "console",')),
    "mut_s8.qnt":        ("inv_s8", lambda t: mutate(t, "enroll", "boundDevice' = boundDevice.put(c, device),", "boundDevice' = boundDevice,", remove=False)),
    "mut_s9.qnt":        ("inv_s9", lambda t: mutate(t, "approve", "boundDevice.get(c) == device,")),
    "mut_s10.qnt":       ("inv_s10", lambda t: mutate(t, "bootstrapEnroll", "creds' = Set(c),", "creds' = creds,", remove=False)),
}

bounds = {
    "mut_s3.qnt": "--max-steps=12 --max-samples=5000",
    "mut_s4.qnt": "--max-steps=16 --max-samples=20000",
    "mut_s6.qnt": "--max-steps=12 --max-samples=5000",
    "mut_s10.qnt": "--max-steps=10 --max-samples=20000",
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
    cmd = f"{Q} run --main=tsapprove --invariant={invariant} {b} spec/mutants/{fname}"
    r = subprocess.run(cmd, shell=True, cwd=ROOT, capture_output=True, text=True, timeout=600)
    violated = "[violation]" in r.stdout and f"❌ {invariant}" in r.stdout
    status = "VIOLATED (good)" if violated else "NO VIOLATION (bad)"
    print(f"{fname:24s} {invariant:18s} {status}")
    if not violated:
        failures.append(f"{fname}: {r.stdout[-400:]} {r.stderr[-400:]}")

if failures:
    print("\nFAILURES:")
    for f in failures:
        print(" ", f)
    sys.exit(1)
print("\nall mutants violate their paired invariant")
