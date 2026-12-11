#!/usr/bin/env python3
"""Semantic review gate: manually checked ASVS-to-WSB anchor associations.

This is an intentionally small *negative* gate. Passing it does not imply that
345 clause associations are correct, or prove conformity with OWASP ASVS.
The anchors reflect source descriptions in OWASP ASVS v5.0.0, cross-checked
against WSB draft controls. No targets are assessed and no network is used.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "research/r2-asvs-345-disposition.json"

# Minimal independently reviewed outcome links. These are *required*
# associations, not exact exclusive mappings.
ANCHORS = {
    "v5.0.0-1.2.1": ("K10",),       # contextual output encoding
    "v5.0.0-1.2.4": ("K01",),       # parameterized database queries
    "v5.0.0-1.2.5": ("K02",),       # OS command injection prevention
    "v5.0.0-3.4.1": ("D07",),       # HSTS response policy
    "v5.0.0-4.1.1": ("E07",),       # correct HTTP Content-Type
    "v5.0.0-5.3.1": ("K11",),       # uploaded content not executable
    "v5.0.0-7.4.1": ("I09",),       # session termination
    "v5.0.0-12.1.1": ("D05",),     # TLS protocol versions
    "v5.0.0-12.2.2": ("D03", "D04"),  # publicly trusted TLS cert
}

def main() -> int:
    data = json.loads(MAPPING.read_text(encoding="utf-8"))
    records = {r["id"]: r for r in data["records"]}
    errors = []
    for ref, expected in ANCHORS.items():
        if ref not in records:
            errors.append(f"{ref}: missing from source inventory")
            continue
        observed = set(records[ref]["wsb_candidates"])
        needed = set(expected)
        if not (observed & needed):
            errors.append(
                f"{ref}: expected at least one of {sorted(needed)}, "
                f"observed {sorted(observed)}"
            )

    # The previous individually curated L1 draft is not authoritative either;
    # count drift as a review signal, not automatically as nonconformance.
    before = json.loads((ROOT / "research/r2-asvs-index.json").read_text(encoding="utf-8"))
    first = {r["id"]: set(r["controls"]) for r in before["records"] if r["level"] == 1}
    changed = [k for k, old in first.items() if old != set(records[k]["wsb_candidates"])]
    disjoint = [
        k for k, old in first.items() if not old.intersection(records[k]["wsb_candidates"])
    ]
    print(f"First-pass L1 associations changed: {len(changed)}/70")
    print(f"First-pass L1 associations with zero overlap: {len(disjoint)}/70")
    print(f"Source records declaring verified equivalence: "
          f"{sum(bool(r['equivalence_verified']) for r in records.values())}/345")
    print(f"Independent anchor mismatches: {len(errors)}/{len(ANCHORS)}")
    for item in errors:
        print("  ERROR:", item)
    if errors:
        print("FAIL — R2 semantic linkage is not ready for full sign-off.")
        return 1
    print("PASS — limited ASVS anchor checks only; independent 345-clause review still required.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
