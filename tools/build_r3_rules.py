#!/usr/bin/env python3
"""Build explicit, review-stage WSB acceptance rules from per-ID authored criteria.

This is an OFFLINE rules compiler, not a security scanner or proof of compliance.
A source link is for traceability only, never an ASVS clause-level PASS.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ("controls/r3-acceptance-a-d.tsv", "controls/r3-acceptance-e-h.tsv",
         "controls/r3-acceptance-i-l.tsv", "controls/r3-acceptance-m-p.tsv")
OUTPUT = ROOT / "controls/r3-acceptance-rules.json"
VALID_MODES = {"E", "A", "I", "O"}
VALID_COLLECTION = {"hybrid", "owner_review"}
SCOPED_ABSENCE_REVIEW = {"B04", "B05", "C06", "E05", "E10"}
NEGATIVE_SEARCH = {"B06", "G01", "G02", "G06"}


def read_json(filename: str):
    return json.loads((ROOT / filename).read_text(encoding="utf-8"))


def compile_rules() -> dict:
    master = read_json("controls/catalog.json")
    baseline = master["controls"]
    refs = {x["id"]: x for x in read_json("research/r2-control-reverse-index.json")["items"]}
    origins = {x["control_id"]: x for x in read_json("research/r2-origin-exceptions.json")["decisions"]}
    result = []
    seen = set()
    for name in FILES:
        for number, raw in enumerate((ROOT / name).read_text(encoding="utf-8").splitlines(), 1):
            if not raw.strip() or raw.startswith("#"):
                continue
            cells = [x.strip() for x in raw.split("|")]
            if len(cells) != 7:
                raise ValueError(f"{name}:{number}: must have exactly 7 columns")
            control, gate, passed, failed, evidence, modes, collection = cells
            if not all(cells) or control in seen:
                raise ValueError(f"{name}:{number}: missing field or repeated ID {control}")
            seen.add(control)
            modes = modes.split(",")
            if set(modes) - VALID_MODES or collection not in VALID_COLLECTION:
                raise ValueError(f"{name}:{number}: unsupported mode/collection")
            catalog = next((x for x in baseline if x["id"] == control), None)
            if catalog is None:
                raise ValueError(f"{name}:{number}: control not in baseline {control}")
            source = refs[control]["by_source"]
            source_basis = (
                {"kind": "WSB_derived", "source": origins[control]["source"],
                 "pointer": origins[control]["pointer"],
                 "reason": origins[control]["rationale"]}
                if not source and control in origins else
                {"kind": "source_conceptual_reference_not_equivalence"}
            )
            if not source and control not in origins:
                raise ValueError(f"{control}: missing WSB-derived origin explanation")
            review_restriction = (
                "Negative threat-intelligence or content checks bound only the recorded observation window; "
                "do not claim the system is malware-free or safe."
                if control in NEGATIVE_SEARCH else
                "Technology absence is not evidence of compliance: document policy, deployment feature and N/A rationale."
                if control in SCOPED_ABSENCE_REVIEW else
                "External or provider-supplied data must be bound to the exact asset, deployment and owner."
            )
            result.append({
                "id": control,
                "category": catalog["category"],
                "requirement": catalog["requirement"],
                "proposed_priority": catalog["priority"],
                "applicability_question": gate,
                "pass_condition": passed,
                "fail_condition": failed,
                "required_evidence": evidence,
                "evidence_modes": modes,
                "collection_plan": collection,
                "review_restriction": review_restriction,
                "falsification_rule": "Only corroborated evidence of the stated FAIL condition produces FAIL. "
                                      "Lack of evidence is UNKNOWN, not FAIL or PASS.",
                "na_rule": "N/A requires documented absence of the relevant feature and reviewer approval; "
                           "a provider-managed feature requires supplier evidence, not N/A.",
                "evidence_freshness": "Configuration/runtime observations must match the deployed release; "
                                      "operational evidence must be within the approved review cycle and state its time window.",
                "source_pointers": source,
                "source_basis": source_basis,
                "verification_level": ("reviewer_attested_operational"
                                      if collection == "owner_review"
                                      else "mixed_evidence_still_requires_review"),
                "scope": "S1–S4 by actual service feature, including CMS administration",
                "rule_status": "draft_requires_independent_acceptance_review",
            })
    expected = {r["id"] for r in baseline}
    if seen != expected or len(result) != master["control_count"] == 130:
        raise AssertionError(f"Unaccounted controls: missing={sorted(expected-seen)}, extra={sorted(seen-expected)}")
    result.sort(key=lambda x: x["id"])
    return {
        "schema_version": "0.1",
        "stage": "R3 acceptance candidate",
        "status": "draft_not_site_validated",
        "source_catalog_sha256": hashlib.sha256((ROOT / "controls/catalog.json").read_bytes()).hexdigest(),
        "count": len(result),
        "provenance": "Individually authored R3 TSV rules keyed by canonical WSB control ID. "
                      "OWASP ASVS links are concept relationships only, not compliance attestations.",
        "unconditional_unknown": "No scoped current evidence or no authorized reviewer => UNKNOWN. "
                                 "An unknown site profile is not automatically N/A.",
        "results": ["PASS", "FAIL", "PARTIAL", "UNKNOWN", "NOT_TESTED", "N/A"],
        "rules": result,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    output = json.dumps(compile_rules(), indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != output:
            raise AssertionError(f"Stale output: {OUTPUT}")
        print("PASS: R3 catalog output matches all 130 authored acceptance rules")
    else:
        OUTPUT.write_text(output, encoding="utf-8")
        print("Generated 130 R3 per-control draft acceptance rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
