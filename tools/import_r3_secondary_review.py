#!/usr/bin/env python3
"""Validate and normalize separate, read-only model reviews of all 130 WSB rules.

The second model provides advisory findings, not a second human signoff.
Recalculate all issue totals rather than trusting model summaries.
"""
from __future__ import annotations
import argparse
import collections
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
IN=ROOT/"research/r3-secondary/raw"
OUT=ROOT/"research/r3-secondary-model-review.json"
FILES=("wsb-r3-secondary-a-h.json","wsb-r3-secondary-i-p.json")
LEVELS={"BLOCKER","MAJOR","MINOR"}


def build():
    baseline=json.loads((ROOT/"controls/catalog.json").read_text(encoding="utf-8"))
    expected={x["id"] for x in baseline["controls"]}
    records={}
    warnings=[]
    batches=[]
    for name in FILES:
        path=IN/name
        data=json.loads(path.read_text(encoding="utf-8"))
        ids=data["coverage_ids"]
        if len(ids)!=len(set(ids)) or len(ids)!=data["reviewed_count"]:
            raise AssertionError(f"{name}: coverage duplicates or count mismatch")
        if set(ids)-expected or set(ids).intersection(records):
            raise AssertionError(f"{name}: scope drift/duplicate across batches")
        issues=data["issues"]
        if len({x["id"] for x in issues})!=len(issues) or not {x["id"] for x in issues}<=set(ids):
            raise AssertionError(f"{name}: issue IDs duplicate or out of scope")
        for finding in issues:
            if finding["severity"] not in LEVELS or not finding.get("risk") or not finding.get("exact_fix_suggestion"):
                raise AssertionError(f"{name}: malformed issue entry")
        actual=collections.Counter(x["severity"].lower() for x in issues)
        for level in LEVELS:
            if data["summary"].get(level.lower(),0)!=actual[level.lower()]:
                warnings.append({"batch":name,"category":"model_issue_count_mismatch","severity":level,
                                 "reported":data["summary"].get(level.lower()),"actual":actual[level.lower()]})
        if data["adequate_count"]+len(issues)!=len(ids):
            warnings.append({"batch":name,"category":"model_adequacy_count_mismatch"})
        byid={x["id"]:x for x in issues}
        for ident in ids:
            records[ident]={
                "id":ident,
                "second_model_verdict":"FLAGGED" if ident in byid else "NO_ISSUE_FLAGGED",
                "second_model_severity":byid[ident]["severity"] if ident in byid else None,
                "second_model_concern":byid[ident]["risk"] if ident in byid else None,
                "second_model_recommendation":byid[ident]["exact_fix_suggestion"] if ident in byid else None,
                "human_independent_signoff":False,
            }
        batches.append({"name":name,"coverage":len(ids),"findings":len(issues),
                        "severity_counts":dict(actual),"original_path":str(path.relative_to(ROOT))})
    if set(records)!=expected or len(records)!=130:
        raise AssertionError("Second model did not review all 130 source IDs")
    ordered=[records[x["id"]] for x in baseline["controls"]]
    findings=[x for x in ordered if x["second_model_verdict"]=="FLAGGED"]
    counts=dict(sorted(collections.Counter(x["second_model_severity"] for x in findings).items()))
    return {
        "status":"second_model_advisory_not_human_signoff",
        "reviewed_count":130,
        "flagged_count":len(findings),
        "by_severity":counts,
        "metadata_warnings":warnings,
        "batches":batches,
        "records":ordered,
        "limitation":"Source-independent draft acceptance criteria audit, not website inspection, actual evidence verification or official ASVS conformance.",
    }


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    result=build()
    serialized=json.dumps(result,indent=2,ensure_ascii=False)+"\n"
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8")!=serialized:
            raise AssertionError("R3 second model ledger not reproducible from raw sources")
        print("PASS: second model reviewed 130 unique WSB controls")
    else:
        OUT.write_text(serialized,encoding="utf-8")
        print("Imported R3 model findings from original read-only reports")
    print("Flagged",result["flagged_count"],"breakdown",result["by_severity"],
          "metadata warnings",result["metadata_warnings"])


if __name__=="__main__":
    main()
