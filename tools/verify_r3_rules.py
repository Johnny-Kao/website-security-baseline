#!/usr/bin/env python3
"""Offline R3 draft acceptance-rule quality gate.

Checks authored content completeness, unique control IDs, source references,
no duplicated rule boilerplate and no premature 'security PASSED' status.
It does NOT validate the truth of a website's controls.
"""
from __future__ import annotations
import collections
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def read(path):
    return json.loads((ROOT/path).read_text(encoding="utf-8"))


def require(value,reason):
    if not value:
        raise AssertionError(reason)


def main():
    master=read("controls/catalog.json")
    rules=read("controls/r3-acceptance-rules.json")
    rev={r["id"]:r for r in read("research/r2-control-reverse-index.json")["items"]}
    origins={r["control_id"]:r for r in read("research/r2-origin-exceptions.json")["decisions"]}
    candidates=read("controls/r3-candidate-rules.json")
    extensions=read("controls/r2-governance-extension.json")
    baseline={c["id"]:c for c in master["controls"]}
    rows=rules["rules"]
    require(len(rows)==len(baseline)==rules["count"]==130,"130 original controls required")
    require(len({r["id"] for r in rows})==130,"duplicate R3 control IDs")
    require(set(r["id"] for r in rows)==set(baseline),"R3 scope mismatch")
    require(rules["status"]=="draft_not_site_validated","R3 cannot claim pass")
    require(rules["source_catalog_sha256"]==hashlib.sha256((ROOT/"controls/catalog.json").read_bytes()).hexdigest(),"wrong source revision")
    required={"id","category","requirement","proposed_priority","applicability_question","pass_condition",
              "fail_condition","required_evidence","evidence_modes","collection_plan",
              "review_restriction","falsification_rule","na_rule","evidence_freshness",
               "source_pointers","source_basis","verification_level","scope","rule_status"}
    for row in rows:
        ident=row["id"]
        require(set(row)==required,f"{ident}: missing or extra rule fields")
        source=baseline[ident]
        for key,orig in [("category","category"),("requirement","requirement"),
                         ("proposed_priority","priority")]:
            require(row[key]==source[orig],f"{ident}: source catalog conflict {key}")
        require(len(row["applicability_question"])>=8 and all(isinstance(row[k],str)
                and len(row[k])>=24 for k in
                ("pass_condition","fail_condition","required_evidence","review_restriction",
                 "falsification_rule","na_rule","evidence_freshness")),
                f"{ident}: vague or empty acceptance statement")
        require(set(row["evidence_modes"])<=set("EAIO") and row["evidence_modes"],f"{ident}: evidence mode")
        require(row["collection_plan"] in {"hybrid","owner_review"},f"{ident}: invalid collection plan")
        require(row["source_pointers"]==rev[ident]["by_source"],f"{ident}: source pointer changed")
        if not row["source_pointers"]:
            require(ident in origins and row["source_basis"]["kind"]=="WSB_derived"
                    and row["source_basis"]["pointer"]==origins[ident]["pointer"],
                    f"{ident}: missing explicit WSB-derived source basis")
        else:
            require(row["source_basis"]["kind"]=="source_conceptual_reference_not_equivalence",
                    f"{ident}: source relationship cannot assert ASVS compliance")
        require(row["verification_level"] in {"reviewer_attested_operational",
                "mixed_evidence_still_requires_review"},f"{ident}: unsupported automation claim")
        require(row["rule_status"]=="draft_requires_independent_acceptance_review",f"{ident}: premature signoff")
    for key in ("applicability_question","pass_condition","fail_condition","required_evidence"):
        unique=len({r[key] for r in rows})
        require(unique >= (120 if key=="applicability_question" else 130),
                f"{key}: excessive duplicated boilerplate {unique}/130")
    negative={"B06","G01","G02","G06"}
    require(all("bound" in next(r["review_restriction"] for r in rows if r["id"]==k).lower()
                for k in negative),"negative reputation/content check needs bounded coverage")
    require(len(candidates["rules"])==13,"must retain 13 candidate rules")
    require({x["id"] for x in candidates["rules"]}==
            {x["id"] for x in extensions["controls"]},"candidate ID drift")
    require(candidates["merged_duplicate"]=={"B08":"B02"},"B08 duplicate must be explicit")
    require(sum(bool(x["scored"]) for x in candidates["rules"])==12,
            "B08 cannot be double-scored")
    require(all(x["review_status"] in {"candidate_not_promoted","merge_into_existing_control"}
                and x["applicability_question"] and x["pass_condition"] and x["fail_condition"]
                and x["required_evidence"] for x in candidates["rules"]),
            "candidate prematurely accepted / blank")
    print("PASS: 130/130 authored R3 acceptance rules with unique criteria, failures and evidence")
    print("PASS: evidence scope/modes, R2 source references and draft-only review status")
    print("PASS: 13 unpromoted candidates, B08 alias excluded from double scoring")
    print("PASS: bounded public negative observations are not treated as general safety proof")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
