#!/usr/bin/env python3
"""Deterministic offline QC for R2 research inventories.

Checks research traceability, not security compliance or source-text equivalence.
Requires Python 3.10+; no network access or third-party packages.
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(relative: str):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def require(ok: bool, message: str):
    if not ok:
        raise AssertionError(message)


def main():
    master = read("controls/catalog.json")
    extension = read("controls/r2-governance-extension.json")
    baseline = master["controls"]
    extra = extension["controls"]
    controls = baseline + extra
    control_ids = {row["id"] for row in controls}
    require(len(baseline) == master["control_count"] == 130, "Master count changed")
    require(len(extra) == 13 and len(control_ids) == 143, "Control IDs missing or repeated")
    require({row["id"] for row in baseline}.isdisjoint({row["id"] for row in extra}), "Overlap")

    old = read("research/r2-asvs-index.json")
    current = read("research/r2-asvs-345-disposition.json")
    a = current["records"]
    require(len(a) == 345 == len(old["records"]), "ASVS count differs")
    expected = {(r["id"], r["level"]) for r in old["records"]}
    actual = {(r["id"], r["source_level"]) for r in a}
    require(actual == expected and len(actual) == 345, "ASVS IDs/levels differ from pinned official inventory")
    require(collections.Counter(r["source_level"] for r in a) == {1: 70, 2: 183, 3: 92},
            "ASVS level distribution")
    require(len({r["section"] for r in a}) == 80, "ASVS section count")
    allowed = {"conceptual_association", "explicit_source_gap"}
    require(all(r["disposition"] in allowed and r["applicability_rule"]
                and r["reason"] and r["focus"] and not r["equivalence_verified"]
                for r in a), "ASVS dispositions/limitations missing")
    require(all(set(r["wsb_candidates"]).issubset(control_ids) for r in a),
            "ASVS invalid WSB candidate")
    fingerprints = {r["id"]: r for r in read("research/r2-asvs-source-hashes.json")["items"]}
    require(set(fingerprints) == {r["id"] for r in a}, "Source digest IDs incomplete")
    require(all(r["source_requirement_sha256"] == fingerprints[r["id"]]["description_sha256"]
                and r["assurance_tier"] == f"L{r['source_level']}"
                and r["higher_than_level_1"] == (r["source_level"] > 1)
                and r["feature_gate"] in {"feature_prerequisite_declared", "requires_target_scope_review"}
                and r["applicability_decision"] == "not_evaluated_without_target"
                and (r["disposition"] == "explicit_source_gap") == (not r["wsb_candidates"])
                for r in a), "ASVS provenance or orthogonal classification inconsistent")
    require(collections.Counter(r["disposition"] for r in a) ==
            current["by_disposition"], "ASVS relationship counters mismatch")
    require(collections.Counter(r["feature_gate"] for r in a) ==
            current["by_feature_gate"], "ASVS feature gate counters mismatch")
    require(collections.Counter(r["assurance_tier"] for r in a) ==
            current["by_assurance_tier"], "ASVS source level counters mismatch")

    ipa_old = read("research/r2-ipa-internetnl-index.json")["ipa"]
    ipa = read("research/r2-ipa-chapter2.json")["clauses"]
    require(len(ipa_old["checklist_rows"]) == 47
            and len({r["source_id"] for r in ipa_old["checklist_rows"]}) == 47,
            "IPA Chapter 1 option inventory differs")
    require(len(ipa) == 24 and len({r["id"] for r in ipa}) == 24, "IPA Chapter 2 count or IDs")
    require({r["chapter"] for r in ipa} == {f"2.{i}" for i in range(1, 8)}, "IPA sections missing")
    require({f"2.7.{i}" for i in range(1, 5)}.issubset({r["id"] for r in ipa}),
            "IPA section 2.7 identifiers malformed")
    require(all(set(r["control_candidates"]).issubset(control_ids) for r in ipa),
            "IPA invalid WSB association")

    inl = read("research/r2-internetnl-v1.12.1.json")
    rows = inl["controls"]
    require(len(rows) == 39, "Internet.nl code-pinned website subtest count")
    require(len({(r["category"], r["source_class"]) for r in rows}) == 39,
            "Internet.nl class identities not unique")
    require(len({(r["category"], r["source_key"]) for r in rows}) == 39,
            "Internet.nl keys missing or duplicate")
    require(collections.Counter(r["category"] for r in rows) ==
            {"IPv6": 5, "DNSSEC": 2, "HTTPS": 23, "Security options": 5, "RPKI": 4},
            "Internet.nl source category distribution")
    require(all(set(r["wsb_candidate"]).issubset(control_ids) and r["disposition"]
                for r in rows), "Internet.nl missing source disposition or WSB association")

    crosswalk = read("research/r2-crosswalk.json")["rows"]
    require(len(crosswalk) == 99 and
            len({(r["source"], r["pointer"]) for r in crosswalk}) == 99,
            "Original source crosswalk count or pointer uniqueness")
    require(all(set(r["controls"]).issubset(control_ids) and r["disposition"]
                for r in crosswalk), "Crosswalk invalid control or missing outcome")

    reverse = read("research/r2-control-reverse-index.json")
    back = reverse["items"]
    require(len(back) == reverse["count"] == 143, "Reverse index count")
    require({r["id"] for r in back} == control_ids, "Reverse index lost controls")
    require(all(sum(map(len, r["by_source"].values())) == r["count"] for r in back),
            "Reverse reference count mismatch")
    require(all(len(v) == len(set(v)) for r in back for v in r["by_source"].values()),
            "Duplicate reverse reference")
    unresolved = {r["id"] for r in back if r["count"] == 0}
    require(unresolved == set(reverse["unreferenced_controls"]),
            "Unreferenced controls inconsistent")
    origin = read("research/r2-origin-exceptions.json")["decisions"]
    require(len(origin) == len({r["control_id"] for r in origin}) == len(unresolved) == 22
            and {r["control_id"] for r in origin} == unresolved,
            "Reverse-index exceptions incomplete")
    require(all(r["rationale"] and r["source"] and r["pointer"] and r["decision"]
                for r in origin), "Provenance exception rationale missing")
    require(next(r for r in origin if r["control_id"] == "B08")["decision"] ==
            "merge-into-B02", "B08 duplication not accounted for")

    # A reverse reference must be traceable to the relevant source inventory
    source_known = collections.defaultdict(set)
    for r in crosswalk:
        source_known[r["source"]].add(str(r["pointer"]))
    for r in a:
        source_known["ASVS"].add(r["id"])
    for r in ipa_old["checklist_rows"]:
        source_known["IPA-D"].add(r["source_id"])
    for r in ipa:
        source_known["IPA-D"].add(r["id"])
    for r in rows:
        source_known["INL"].add(r["source_key"])
    for r in back:
        for src, pointers in r["by_source"].items():
            require(set(pointers).issubset(source_known[src]),
                    f"Unresolvable reverse source pointer: {r['id']} {src}")

    print("PASS — R2 source reconciliation integrity")
    print("  WSB controls: 130 draft + 13 candidates (143 unique IDs)")
    print("  ASVS: 345/345 versioned IDs, 80 sections, levels 70/183/92")
    print("  IPA: 47 implementation options; 24 Chapter-2 topics across seven sections")
    print("  Internet.nl: 39 website subtests in five categories")
    print("  External source topic crosswalk: 99 unique pointers")
    print(f"  Reverse traceability: 143 controls, {len(origin)} explicit origin exceptions")
    print("  Distinction preserved: source association is NOT ASVS certification")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
