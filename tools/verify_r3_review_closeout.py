#!/usr/bin/env python3
"""Reconcile independent model review stages of all 56 R3 draft-rule findings.

Second/third model advice is not independent human signoff or site compliance.
"""
from __future__ import annotations
import argparse
import collections
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"research/r3-review-closeout.json"


def read(path: str):
    return json.loads((ROOT/path).read_text(encoding="utf-8"))


def compile():
    initial=read("research/r3-secondary-model-review.json")
    postfix=read("research/r3-postfix-verification.json")
    narrow=read("research/r3-secondary/raw/wsb-r3-final-five.json")
    i08=read("research/r3-secondary/raw/wsb-r3-final-i08.json")
    originals={x["id"]:x for x in initial["records"] if x["second_model_verdict"]=="FLAGGED"}
    previous={x["id"]:x for x in postfix["records"]}
    if len(originals)!=56 or len(previous)!=56 or set(originals)!=set(previous):
        raise AssertionError("Original 56 issues and post-fix reviews differ")
    target={"I01","I03","I08","L06","N05"}
    if set(narrow["reviewed_ids"])!=target or len(narrow["items"])!=5:
        raise AssertionError("Five-item re-review is incomplete")
    latest={x["id"]:x for x in narrow["items"]}
    if set(latest)!=target:
        raise AssertionError("Narrow review item count or IDs not unique")
    counted=collections.Counter(x["verdict"] for x in latest.values())
    if dict(counted)!={k:v for k,v in narrow["counts"].items() if v}:
        raise AssertionError("Do not trust narrow-model aggregate totals")
    if not (i08.get("id")=="I08" and i08.get("verdict")=="FIXED"
            and i08.get("human_signoff") is False and not i08.get("unresolved_issues")):
        raise AssertionError("Final AAL1 correction does not have complete independent model review")
    result=[]
    for ident,old in originals.items():
        prior=previous[ident]
        final=prior["postfix_model_verdict"]
        reason=prior["postfix_model_reason"]
        review_file="research/r3-postfix-verification.json"
        if final=="PARTIAL":
            if ident not in latest:
                raise AssertionError(f"{ident}: unreviewed post-fix issue")
            entry=latest[ident]
            final=entry["verdict"]
            reason=entry["rationale"]
            review_file="research/r3-secondary/raw/wsb-r3-final-five.json"
            if ident=="I08":
                final=i08["verdict"]
                reason=i08["rationale"]
                review_file="research/r3-secondary/raw/wsb-r3-final-i08.json"
        if final not in {"FIXED","REJECTED"}:
            raise AssertionError(f"{ident}: unresolved independent model finding {final}")
        if final=="REJECTED" and ident!="N03":
            raise AssertionError(f"{ident}: unaccounted model finding rejection")
        result.append({
            "id":ident,
            "original_severity":old["second_model_severity"],
            "original_concern":old["second_model_concern"],
            "independent_model_final_verdict":final,
            "final_reason":reason,
            "review_record":review_file,
            "source_truth_verified":False,
            "human_acceptance_signoff":False,
        })
    finalcounts=dict(sorted(collections.Counter(x["independent_model_final_verdict"] for x in result).items()))
    if len(result)!=56 or finalcounts!={"FIXED":55,"REJECTED":1}:
        raise AssertionError(f"Unexpected independent model closeout tally: {finalcounts}")
    return {
        "status":"R3-second-model-draft-review-closeout; no human or site signoff",
        "total":56,"reviewed_original":130,"final_outcome":finalcounts,
        "original_findings":{"BLOCKER":10,"MAJOR":45,"MINOR":1},
        "human_acceptance_signoffs":0,
        "evidence_scope":"Offline policy/schema/reviewer-attestation behavior only, not any actual site's controls",
        "records":result,
    }


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    args=ap.parse_args()
    doc=compile()
    rendered=json.dumps(doc,ensure_ascii=False,indent=2)+"\n"
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8")!=rendered:
            raise AssertionError("R3 independent model closeout differs from saved source reviews")
        print("PASS: 56 model concerns reconciled; 55 FIXED, N03 rejected as misframed")
    else:
        OUT.write_text(rendered,encoding="utf-8")
        print("Generated independent-model R3 review closeout")
    print("Limits: 0 second human signoffs, 0 real target verifications")


if __name__=="__main__":
    main()
