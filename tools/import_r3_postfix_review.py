#!/usr/bin/env python3
"""Normalize post-fix independent-model QA; never trust self-reported totals.

This source-independent model audit is not a second human acceptance signoff.
Retain unresolved and disputed issues rather than turning a model verdict into
proof that real security requirements are met.
"""
from __future__ import annotations
import argparse
import collections
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
RAW=ROOT/"research/r3-secondary/raw"
OUTPUT=ROOT/"research/r3-postfix-verification.json"
FILES=("wsb-r3-postfix-a-h.json","wsb-r3-postfix-i-p.json")
VERDICTS={"FIXED","PARTIAL","OPEN","REJECTED"}


def build():
    old=json.loads((ROOT/"research/r3-secondary-model-review.json").read_text(encoding="utf-8"))
    original={r["id"]:r for r in old["records"] if r["second_model_verdict"]=="FLAGGED"}
    got={}
    warnings=[]
    batches=[]
    for file in FILES:
        data=json.loads((RAW/file).read_text(encoding="utf-8"))
        issues=data["issues"]
        coverage=data["coverage_ids"]
        if len(coverage)!=len(set(coverage)) or len(issues)!=len(set(x["id"] for x in issues)):
            raise AssertionError(f"{file}: duplicated review IDs")
        if set(coverage)!={x["id"] for x in issues}:
            raise AssertionError(f"{file}: post-fix coverage must match exact flagged finding IDs")
        if set(coverage)-set(original) or set(coverage)&set(got) or len(issues)!=data["issues_reviewed"]:
            raise AssertionError(f"{file}: invalid scope or reported count")
        counts=collections.Counter(x["verdict"] for x in issues)
        if not set(counts)<=VERDICTS:
            raise AssertionError(f"{file}: invalid review verdict")
        for kind in VERDICTS:
            if data["counts"].get(kind,0)!=counts[kind]:
                warnings.append({"batch":file,"kind":"model_counter_mismatch","verdict":kind,
                                 "reported":data["counts"].get(kind,0),"computed":counts[kind]})
        for r in issues:
            if not r.get("reason"):
                raise AssertionError(f"{file}: missing rationale for {r['id']}")
            got[r["id"]]={
                "id":r["id"],
                "original_severity":original[r["id"]]["second_model_severity"],
                "original_concern":original[r["id"]]["second_model_concern"],
                "postfix_model_verdict":r["verdict"],
                "postfix_model_reason":r["reason"],
                "human_signoff":False,
            }
        batches.append({"source_file":str((RAW/file).relative_to(ROOT)), "issues_reviewed":len(issues),
                        "recomputed":dict(sorted(counts.items()))})
    if set(got)!=set(original) or len(got)!=56:
        raise AssertionError(f"Post-fix audit incomplete: {sorted(set(original)-set(got))}")
    rows=[got[r["id"]] for r in old["records"] if r["id"] in got]
    return {
        "scope":"R3 56 originally flagged draft criteria",
        "status":"postfix_second_model_review_not_human_acceptance",
        "count":len(rows),
        "by_postfix_verdict":dict(sorted(collections.Counter(x["postfix_model_verdict"] for x in rows).items())),
        "metadata_warnings":warnings,
        "batches":batches,
        "records":rows,
    }


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    doc=build()
    rendered=json.dumps(doc,ensure_ascii=False,indent=2)+"\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8")!=rendered:
            raise AssertionError("Postfix reviewer report changed or stale")
        print("PASS: post-fix independent model review is ID-complete")
    else:
        OUTPUT.write_text(rendered,encoding="utf-8")
        print("Normalized post-fix model review")
    print("Issues",doc["count"],"verdicts",doc["by_postfix_verdict"],
          "model summary warnings",doc["metadata_warnings"])


if __name__=="__main__":
    main()
