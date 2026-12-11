#!/usr/bin/env python3
"""Conservative offline R3 evidence-attestation summarizer.

This does NOT verify whether attached evidence is true or execute any scanner.
It requires a recorded reviewer attestation before emitting PASS, FAIL, or N/A.
Always bind evidence to the exact authorized asset and deployed release.
"""
from __future__ import annotations
import argparse
import collections
import datetime as dt
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
NEGATIVE_ONLY={"B06","G01","G02","G06"}
RESULTS={"PASS","FAIL","PARTIAL","UNKNOWN","NOT_TESTED","N/A"}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def valid_review(e, rule, scope):
    if e.get("control_id")!=rule["id"] or e.get("asset_id")!=scope["asset_id"]:
        return False
    if not e.get("reviewer_id") or e.get("reviewer_attestation") is not True:
        return False
    if not e.get("artifact_id") or not e.get("observed_at") or not e.get("evidence_current"):
        return False
    try:
        observation_date=dt.date.fromisoformat(str(e["observed_at"])[:10])
        assessment_date=dt.date.fromisoformat(scope["assessed_at"])
    except (ValueError, TypeError):
        return False
    if observation_date>assessment_date:
        return False
    if e.get("release_id")!=scope["release_id"] or e.get("scope_match") is not True:
        return False
    if e.get("mode") not in rule["evidence_modes"]:
        return False
    return True


def decide(rule, observations, scope):
    current=[x for x in observations if valid_review(x,rule,scope)]
    invalid=len(observations)-len(current)
    failure=[x for x in current if x.get("finding")=="confirmed_fail"]
    if failure:
        status="FAIL"
        why="A reviewer confirmed a disallowed outcome within the scoped release"
    else:
        passed=[x for x in current if x.get("finding")=="supports_pass"]
        na=[x for x in current if x.get("finding")=="feature_absent"]
        partial=[x for x in current if x.get("finding")=="partial"]
        if na and passed:
            status="PARTIAL"
            why="Conflicting evidence of scope and feature absence requires review"
        elif na and all(x.get("owner_approved") and x.get("absence_reason") and
                        x.get("feature_inventory_id") for x in na) and not rule["applicability_question"].lower().startswith("all "):
            status="N/A"
            why="Explicitly evidenced and reviewer/owner-approved feature absence"
        elif passed and any(x.get("criteria_coverage")=="complete" and
                            (rule["id"] not in NEGATIVE_ONLY or
                             (x.get("lookback_scope") and x.get("triage_reviewed")))
                            for x in passed):
            status="PASS"
            why="Reviewer-attested criteria coverage; supporting artifacts not independently validated by this script"
        elif passed or partial or na:
            status="PARTIAL"
            why="Some relevant reviewed evidence exists but full coverage is not established"
        elif any(x.get("finding")=="not_tested" for x in observations):
            status="NOT_TESTED"
            why="No usable reviewed evidence; work explicitly marked not tested"
        else:
            status="UNKNOWN"
            why="No usable current reviewer-attested, scoped evidence"
    return {"id":rule["id"],"status":status,"proposed_priority":rule["proposed_priority"],
            "evidence_ids":[e["artifact_id"] for e in current],
            "invalid_evidence_records":invalid,"basis":why}


def evaluate(data, rules):
    scope=data.get("scope",{})
    required={"asset_id","release_id","authorized_by","assessed_at"}
    if any(not scope.get(key) for key in required) or data.get("synthetic_or_authorized") not in {"synthetic","authorized"}:
        raise ValueError("Assessment must identify authorized or synthetic asset, release, authorizer and date")
    dt.date.fromisoformat(scope["assessed_at"])
    evidence=data.get("evidence",[])
    if not isinstance(evidence,list):
        raise ValueError("Evidence must be a list")
    known={r["id"] for r in rules}
    if any(x.get("control_id") not in known for x in evidence):
        raise ValueError("Evidence contains control outside draft WSB baseline")
    items=[]
    for rule in rules:
        items.append(decide(rule,[e for e in evidence if e.get("control_id")==rule["id"]],scope))
    counts=dict(sorted(collections.Counter(x["status"] for x in items).items()))
    unresolved=[x["id"] for x in items if x["proposed_priority"]=="P0" and x["status"] in
                {"FAIL","PARTIAL","UNKNOWN","NOT_TESTED"}]
    return {
        "assessment_id":data.get("assessment_id","unnamed"),
        "asset_id":scope["asset_id"],"release_id":scope["release_id"],
        "assessed_at":scope["assessed_at"],"scope_type":data["synthetic_or_authorized"],
        "assurance_statement":"UNVERIFIED OWNER/REVIEWER ATTESTATIONS ONLY; metadata and declarations checked, artifact truth NOT automatically verified; no ASVS certification.",
        "control_count":len(rules),"status_counts":counts,
        "proposed_priority_P0_open":unresolved,
        "reports":items,
    }


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--input",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    rules=read(ROOT/"controls/r3-acceptance-rules.json")["rules"]
    result=evaluate(read(args.input),rules)
    output=json.dumps(result,ensure_ascii=False,indent=2)+"\n"
    if args.output:
        if args.output.resolve()==args.input.resolve():
            raise ValueError("Do not overwrite original evidence")
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(output,encoding="utf-8")
        print(f"Saved redacted decision metadata: {args.output}")
    else:
        print(output)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
