#!/usr/bin/env python3
"""ASVS semantic regression gate across all 80 version-5.0.0 sections.

Independently chosen anchors reflect the source requirement text and canonical
WSB security outcome, NOT the algorithm which generates the mapping. Passing
this gate is necessary but not a certification of ASVS equivalence or a live site.
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "research/r2-asvs-345-disposition.json"

# Required semantic WSB associations. Tuples allow alternative directly
# relevant controls when exact responsibility is split across WSB controls.
# At least one anchor from each official ASVS section, covering all 17 chapters.
ANCHORS = {
    "1.1.1": ("K10",),
    "1.2.1": ("K10",), "1.2.4": ("K01",), "1.2.5": ("K02",),
    "1.2.7": ("K10",), "1.2.10": ("K10",),
    "1.3.1": ("K03",), "1.3.6": ("K06",), "1.3.7": ("K09",),
    "1.5.1": ("K08",),
    "2.1.1": ("K10",), "2.1.2": ("K12",), "2.2.2": ("K10",),
    "2.3.3": ("K12",), "2.4.1": ("O02",),
    "3.2.2": ("K03",), "3.3.1": ("I07",),
    "3.4.1": ("D07",), "3.4.2": ("E06",), "3.4.3": ("E01",),
    "3.4.4": ("E03",), "3.4.6": ("E02",),
    "3.5.1": ("K04",), "3.6.1": ("N04",),
    "3.7.2": ("G03",),
    "4.1.1": ("E07",), "4.1.2": ("D02",), "4.1.3": ("C06",),
    "4.1.5": ("M03",),
    "4.3.1": ("L05",), "4.4.1": ("M03",),
    "5.1.1": ("K11",), "5.2.1": ("K11",), "5.2.3": ("K11",),
    "5.3.1": ("K11",), "5.3.2": ("K05",), "5.4.3": ("G01",),
    "6.1.1": ("I04",), "6.2.1": ("I02",), "6.2.3": ("I10",),
    "6.3.1": ("I04",), "6.3.2": ("H07",), "6.3.5": ("P04",),
    "6.4.4": ("I05",), "6.5.1": ("I01",), "6.6.4": ("I04",),
    "6.7.2": ("I01",),
    "7.1.1": ("I08",), "7.3.1": ("I08",),
    "7.4.1": ("I09",), "7.5.1": ("I10",), "7.6.1": ("I08",),
    "8.1.1": ("J01",), "8.1.2": ("J02",), "8.2.1": ("J01",),
    "8.2.3": ("J02",), "8.3.2": ("J01",), "8.4.1": ("J04",),
    "9.2.3": ("L07",),
    "10.1.1": ("L07",), "10.2.1": ("L01",), "10.2.3": ("L07",),
    "10.3.2": ("L02",), "10.4.3": ("L07",), "10.4.11": ("L07",),
    "10.5.4": ("L01",), "10.6.1": ("L01",),
    "11.1.1": ("M07",), "11.2.3": ("M01",), "11.3.1": ("M01",),
    "11.4.2": ("I03",), "11.5.1": ("I06",),
    "12.1.1": ("D05",), "12.2.2": ("D03", "D04"), "12.3.2": ("D04",),
    "13.1.1": ("A01",), "13.2.1": ("L01",), "13.3.1": ("N05",),
    "13.4.1": ("F04",), "13.4.6": ("E09",),
    "14.1.1": ("A04",), "14.2.1": ("F02",), "14.3.1": ("I09",),
    "15.1.1": ("N09",), "15.2.1": ("N02",), "15.3.1": ("L04",),
    "15.4.2": ("K12",),
    "16.1.1": ("P01",), "16.3.1": ("P01",),
    "16.4.2": ("P03",), "16.5.1": ("F06",),
    "17.1.1": ("C02",), "17.2.1": ("M07",), "17.3.1": ("L05",),
}

# The draft WSB does not have a narrowly corresponding objective for these.
# Absence is explicit: it must not be hidden with arbitrary broad associations.
UNMAPPED_IDS = {
    "1.4.1", "1.4.2", "1.4.3",
    "3.1.1", "3.7.5",
    "4.2.1", "4.2.2", "4.2.3", "4.2.5", "4.3.2", "4.4.2",
    "10.3.5", "10.4.13", "10.4.14", "10.4.15", "10.4.16",
    "10.7.1", "10.7.2", "10.7.3",
    "11.2.4", "11.2.5", "11.7.1",
    "12.1.3", "12.1.5", "13.3.3",
    "15.3.6", "15.3.7",
    "17.2.2", "17.2.3", "17.2.8",
    "3.2.3", "3.3.5", "3.5.5", "3.5.6", "4.2.4",
    "6.3.6", "6.5.3", "6.5.4", "6.5.8",
    "6.7.1", "6.8.1", "6.8.2", "6.8.3",
    "7.1.2", "7.2.1", "7.6.2", "9.1.1", "9.1.2", "9.1.3",
    "10.3.4",
    "11.2.1", "11.4.1", "11.4.3", "11.5.2", "11.6.1", "11.6.2", "11.7.2",
    "13.4.4", "14.3.3", "15.1.5", "15.3.3",
    "16.2.2", "16.2.3", "16.2.4", "16.4.1", "16.5.2",
    "17.2.4", "17.2.6",
}


def main() -> int:
    data = json.loads(MAPPING.read_text(encoding="utf-8"))
    records = {r["id"]: r for r in data["records"]}
    errors = []
    for short_id, expected in ANCHORS.items():
        ref = "v5.0.0-" + short_id
        if ref not in records:
            errors.append(f"{ref}: missing from source inventory")
            continue
        observed = set(records[ref]["wsb_candidates"])
        if not observed.intersection(expected):
            errors.append(
                f"{ref}: expected at least one of {expected}, observed {sorted(observed)}"
            )
    for short_id in UNMAPPED_IDS:
        ref = "v5.0.0-" + short_id
        entry = records.get(ref)
        if not entry or entry["wsb_candidates"] or entry["disposition"] != "explicit_source_gap":
            errors.append(f"{ref}: must be an explicit source gap, not a forced association")

    sections = {r["section"] for r in records.values()}
    audited_sections = {"V" + ".".join(i.split(".")[:2]) for i in ANCHORS} | {
        "V" + ".".join(i.split(".")[:2]) for i in UNMAPPED_IDS
    }
    if sections != audited_sections:
        errors.append(f"Missing section-level semantic anchors: {sorted(sections - audited_sections)}")

    reasons = [r["focus"] for r in records.values()]
    if len(reasons) != len(set(reasons)):
        errors.append("Repeated clause-specific focus: each source ID requires a distinct reason")
    if any(not r["applicability_rule"] or r["equivalence_verified"] for r in records.values()):
        errors.append("Missing applicability or unsupported certification-equivalence claim")

    before = json.loads((ROOT / "research/r2-asvs-index.json").read_text(encoding="utf-8"))
    first = {r["id"]: set(r["controls"]) for r in before["records"] if r["level"] == 1}
    changed = [k for k, old in first.items() if old != set(records[k]["wsb_candidates"])]
    disjoint = [k for k, old in first.items() if not old.intersection(records[k]["wsb_candidates"])]

    print(f"First-pass L1 associations changed: {len(changed)}/70")
    print(f"First-pass L1 associations with zero overlap: {len(disjoint)}/70")
    print(f"Independently checked sections: {len(audited_sections)}/80")
    print(f"Independent semantic anchors: {len(ANCHORS)}; explicit gap anchors: {len(UNMAPPED_IDS)}")
    print(f"Source records declaring verified ASVS equivalence: "
          f"{sum(bool(r['equivalence_verified']) for r in records.values())}/345")
    print(f"Semantic regression failures: {len(errors)}")
    for item in errors:
        print("  ERROR:", item)
    if errors:
        print("FAIL — R2 semantic linkage not ready.")
        return 1
    print("PASS — sampled semantic mapping and explicit gaps; no ASVS certification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
