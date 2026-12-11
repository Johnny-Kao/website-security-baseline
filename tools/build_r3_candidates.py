#!/usr/bin/env python3
"""Compile R3 draft acceptance criteria for the 13 R2 candidate extensions.

B08 is explicitly an alias for existing B02 and excluded from scoring.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/"controls/r3-candidate-rules.json"


def build():
    orig=json.loads((ROOT/"controls/r2-governance-extension.json").read_text(encoding="utf-8"))
    entries={}
    source=ROOT/"controls/r3-acceptance-candidates.tsv"
    for line_no,line in enumerate(source.read_text(encoding="utf-8").splitlines(),1):
        if not line.strip() or line.startswith("#"): continue
        parts=[x.strip() for x in line.split("|")]
        if len(parts)!=7 or not all(parts) or parts[0] in entries:
            raise ValueError(f"{source.name}:{line_no}: missing invalid or duplicate row")
        ident,gate,passed,failed,evidence,modes,collection=parts
        if collection not in {"hybrid","owner_review"} or not set(modes.split(",")) <= set("EAIO"):
            raise ValueError(f"{ident}: invalid evidence collection")
        entries[ident]=dict(applicability_question=gate,pass_condition=passed,fail_condition=failed,
                            required_evidence=evidence,evidence_modes=modes.split(","),
                            collection_plan=collection)
    expected={x["id"] for x in orig["controls"]}
    if len(entries)!=13 or expected!=set(entries):
        raise AssertionError(f"Candidate row mismatch {sorted(expected-set(entries))}")
    rules=[]
    for c in orig["controls"]:
        ident=c["id"]
        status="merge_into_existing_control" if ident=="B08" else "candidate_not_promoted"
        rules.append({**c,**entries[ident],"review_status":status,
                      "scored":ident!="B08","canonical_id":"B02" if ident=="B08" else ident,
                      "source_layer":"unapproved R2 extension"})
    return {"stage":"R3","status":"candidates_not_promoted",
            "count":len(rules),"potential_unique_additions":12,"merged_duplicate":{"B08":"B02"},
            "rules":rules}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    args=ap.parse_args()
    serialized=json.dumps(build(),ensure_ascii=False,indent=2)+"\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8")!=serialized:
            raise AssertionError("Generated candidate artifact does not match inputs")
        print("PASS: 13 extension candidates, B08 merged into B02")
    else:
        OUTPUT.write_text(serialized,encoding="utf-8")
        print("Generated 13 R3 candidate rules; B08 not separately scored")


if __name__=="__main__":
    main()
