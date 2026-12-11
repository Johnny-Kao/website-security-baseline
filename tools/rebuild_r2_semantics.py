#!/usr/bin/env python3
"""Rebuild R2 ASVS semantic associations and reverse source index.

Inputs: three human-curated, ID-keyed mapping tables + pinned ASVS inventory.
Outputs are deterministic, offline, versioned research data, not ASVS certification.
No heuristic keyword inference, fallback to section mapping, or network access.
"""
from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CURATION = [
    "research/r2-asvs-curation-v1-v5.tsv",
    "research/r2-asvs-curation-v6-v10.tsv",
    "research/r2-asvs-curation-v11-v17.tsv",
]
SOURCES = {
    "ASVS": "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv",
}
OUT1 = "research/r2-asvs-345-disposition.json"
OUT2 = "research/r2-control-reverse-index.json"


def load(name: str):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def put(name: str, value: dict, check: bool):
    destination = ROOT / name
    serialized = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if check:
        if not destination.exists() or destination.read_text(encoding="utf-8") != serialized:
            raise AssertionError(f"Generated file stale: {name}")
    else:
        destination.write_text(serialized, encoding="utf-8")


def curated_rows() -> dict[str, dict]:
    result: dict[str, dict] = {}
    for path in CURATION:
        for line_number, line in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("|")
            if len(parts) != 3:
                raise ValueError(f"{path}:{line_number}: invalid mapping fields")
            sid, raw_controls, focus = (p.strip() for p in parts)
            if not sid.startswith("V") or not focus or sid in result:
                raise ValueError(f"{path}:{line_number}: invalid or duplicate source ID {sid}")
            controls = [] if raw_controls == "-" else raw_controls.split(",")
            if len(set(controls)) != len(controls):
                raise ValueError(f"{sid}: duplicate WSB controls")
            result[sid] = {"wsb_candidates": controls, "reason": focus}
    return result


def secondary_adjudications() -> dict[str, dict]:
    """Read explicit resolutions of the 42 model-flagged wrong mappings.

    Preserve initial curation unchanged; never infer a replacement from model
    suggestions without separately authored decision and rationale.
    """
    result = {}
    path = "research/r2-secondary-adjudication.tsv"
    for number, raw in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.startswith("#"):
            continue
        cells = [x.strip() for x in raw.split("|")]
        if len(cells) != 4 or not all(cells) or cells[0] in result:
            raise ValueError(f"{path}:{number}: invalid or duplicate adjudication")
        ident, decision, alternatives, reason = cells
        if decision not in {"gap", "reassign", "retain_partial"}:
            raise ValueError(f"{path}:{number}: unsupported decision")
        if (decision == "gap") != (alternatives == "-"):
            raise ValueError(f"{path}:{number}: gap and replacement conflict")
        result[ident] = {"decision": decision, "controls": [] if alternatives == "-"
                         else alternatives.split(","), "reason": reason}
    return result


def scope_rows() -> dict[str, dict]:
    source = "research/r2-asvs-applicability-v5.tsv"
    result = {}
    for number, line in enumerate((ROOT / source).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) != 3 or not all(cells) or cells[0] in result:
            raise ValueError(f"Invalid applicability scope {source}:{number}")
        section, feature, rule = cells
        result[section] = {"scope_feature": feature, "applicability_rule": rule}
    return result


def generate(check: bool):
    original = load("research/r2-asvs-index.json")
    authoritative = {r["id"]: r for r in original["records"]}
    explicit = curated_rows()
    secondary_review = load("research/r2-secondary-model-review.json")
    secondary = {r["id"].replace("v5.0.0-", "V", 1): r
                 for r in secondary_review["records"]}
    adjudicated = secondary_adjudications()
    expected = {sid.replace("v5.0.0-", "V", 1): row for sid, row in authoritative.items()}
    if set(expected) != set(explicit) or len(expected) != 345:
        raise AssertionError(
            f"ASVS inventory mismatch: missing {sorted(set(expected) - set(explicit))}, "
            f"extra {sorted(set(explicit) - set(expected))}"
        )
    if set(secondary) != set(expected):
        raise AssertionError("Independent model advisory review is not 345-ID complete")
    flagged = {sid for sid, record in secondary.items()
               if record["secondary_model_verdict"] == "WRONG"}
    if set(adjudicated) != flagged or len(adjudicated) != 42:
        raise AssertionError("Incorrect model-review mapping missing explicit adjudication")
    for sid, correction in adjudicated.items():
        current = explicit[sid]
        if correction["decision"] == "retain_partial" and correction["controls"] != current["wsb_candidates"]:
            raise AssertionError(f"{sid}: purported retained mapping differs from old")
        explicit[sid] = {"wsb_candidates": correction["controls"],
                         "reason": correction["reason"]}

    controls = load("controls/catalog.json")["controls"]
    proposed = load("controls/r2-governance-extension.json")["controls"]
    control_ids = {row["id"] for row in controls + proposed}
    official_section_names = load("research/r2-asvs-source-sections.json")["section_names"]
    digests = {r["id"]: r for r in load("research/r2-asvs-source-hashes.json")["items"]}
    scopes = scope_rows()
    expected_sections = {r["section"] for r in authoritative.values()}
    if (set(scopes) != expected_sections or set(official_section_names) != expected_sections
            or len(scopes) != 80):
        raise AssertionError(
            f"Applicability scope mismatch: missing {sorted(expected_sections - set(scopes))}, "
            f"extra {sorted(set(scopes) - expected_sections)}"
        )
    if set(digests) != set(authoritative):
        raise AssertionError("ASVS official source digest inventory differs from pinned IDs")
    result = []
    for identifier, source in authoritative.items():
        short_id = identifier.replace("v5.0.0-", "V", 1)
        mapping = explicit[short_id]
        if not set(mapping["wsb_candidates"]).issubset(control_ids):
            raise AssertionError(f"Invalid WSB control on {identifier}")
        scope = scopes[source["section"]]["scope_feature"]
        applicability = scopes[source["section"]]["applicability_rule"]
        digest = digests[identifier]
        if digest["level"] != source["level"] or digest["section"] != source["section"]:
            raise AssertionError(f"Source hash identity mismatch: {identifier}")
        # These are intentionally orthogonal dimensions: L3 can also be conditional
        # and can have no sufficiently specific WSB control.
        disposition = "explicit_source_gap" if not mapping["wsb_candidates"] else "conceptual_association"
        feature_gate = ("feature_prerequisite_declared" if applicability.startswith("Only ")
                        else "requires_target_scope_review")
        result.append({
            "id": identifier,
            "source_level": source["level"],
            "section": source["section"],
            "section_name": official_section_names[source["section"]],
            "source_uri": SOURCES["ASVS"],
            "source_requirement_sha256": digest["description_sha256"],
            "focus": mapping["reason"],
            "wsb_candidates": mapping["wsb_candidates"],
            "scope_feature": scope,
            "applicability_rule": applicability,
            "feature_gate": feature_gate,
            "applicability_decision": "not_evaluated_without_target",
            "assurance_tier": f"L{source['level']}",
            "higher_than_level_1": source["level"] > 1,
            "disposition": disposition,
            "reason": mapping["reason"] +
                (" — no sufficiently specific WSB control; keep ASVS as an independent requirement."
                 if not mapping["wsb_candidates"] else
                 " — linked to WSB outcome, not accepted as independent ASVS equivalence."),
            "equivalence_verified": False,
            "secondary_model_verdict": secondary[short_id]["secondary_model_verdict"],
            "secondary_review_type": "advisory_second_model_not_human_signoff",
            "secondary_adjudication": adjudicated.get(short_id, {}).get("decision",
                                  "conceptual_review_requires_clausal_acceptance_evidence"),
            "needs_source_specific_evidence": True,
            "review_granularity": "individually authored source-to-control mapping with no heuristic fallback",
            "curation_source": "research/r2-asvs-curation-v1-v5.tsv"
                if int(source["section"].split(".")[0][1:]) <= 5
                else ("research/r2-asvs-curation-v6-v10.tsv"
                      if int(source["section"].split(".")[0][1:]) <= 10
                      else "research/r2-asvs-curation-v11-v17.tsv"),
        })

    groups = collections.Counter(r["disposition"] for r in result)
    features = collections.Counter(r["feature_gate"] for r in result)
    levels = collections.Counter(r["assurance_tier"] for r in result)
    asvs = {
        "source": "OWASP ASVS v5.0.0",
        "source_release": "2025-05-30",
        "source_blob_sha": original["blob_sha"],
        "license": "CC BY-SA 4.0; © OWASP Foundation. Independent WSB summaries; original source text not republished.",
        "status": "semantic-research-draft; independent-ASVS-equivalence-not-established",
        "review_method": "Exact source IDs and per-clause authored rationales; feature gate, assurance tier, relationship and target verification status are independent dimensions. Source wording is traceable by SHA256. Independent ASVS conformance is NOT asserted.",
        "total": 345,
        "by_disposition": dict(sorted(groups.items())),
        "by_feature_gate": dict(sorted(features.items())),
        "by_assurance_tier": dict(sorted(levels.items())),
        "records": result,
    }
    put(OUT1, asvs, check)

    crosswalk = load("research/r2-crosswalk.json")["rows"]
    ipa = load("research/r2-ipa-internetnl-index.json")["ipa"]["checklist_rows"]
    ipa2 = load("research/r2-ipa-chapter2.json")["clauses"]
    inl = load("research/r2-internetnl-v1.12.1.json")["controls"]
    references = {c: collections.defaultdict(set) for c in control_ids}

    def link(ref: str, source: str, locator: str):
        if ref not in references:
            raise ValueError(f"Unrecognized WSB ID: {ref}")
        references[ref][source].add(locator)

    for r in crosswalk:
        for c in r["controls"]:
            link(c, r["source"], str(r["pointer"]))
    for r in result:
        for c in r["wsb_candidates"]:
            link(c, "ASVS", r["id"])
    for r in ipa:
        for c in r["control_candidates"]:
            link(c, "IPA-D", r["source_id"])
    for r in ipa2:
        for c in r["control_candidates"]:
            link(c, "IPA-D", r["id"])
    for r in inl:
        for c in r["wsb_candidate"]:
            link(c, "INL", r["source_key"])

    back = []
    for row in controls + proposed:
        by = {name: sorted(items) for name, items in sorted(references[row["id"]].items())}
        back.append({
            "id": row["id"],
            "layer": "candidate" if row in proposed else "draft",
            "by_source": by,
            "count": sum(len(s) for s in by.values()),
        })
    missing = [r["id"] for r in back if r["count"] == 0]
    reverse = {
        "schema_version": "0.1",
        "generated_date": "2026-12-12",
        "status": "regenerated-reverse-reference-index; associations-not-equivalence",
        "count": len(back),
        "unreferenced_controls": missing,
        "notes": "Regenerated from exact forward source pointers, manually reviewed ASVS topic associations and IPA/INL source inventories. A pointer does not prove control equivalence. Missing direct pointers require separate origin exceptions.",
        "items": back,
    }
    put(OUT2, reverse, check)
    print(f"{'PASS (check)' if check else 'Generated'}: 345 explicit ASVS clause mappings; "
          f"{len([r for r in result if not r['wsb_candidates']])} explicit gaps; "
          f"143 WSB records; {len(missing)} unreferenced controls.")
    print("Dispositions:", dict(groups))
    if missing:
        print("Missing-origin records:", ", ".join(missing))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="verify generated files without editing")
    args = parser.parse_args()
    generate(args.check)
