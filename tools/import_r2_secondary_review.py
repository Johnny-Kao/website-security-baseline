#!/usr/bin/env python3
"""Normalize separate read-only model review outputs and verify 345 ID coverage.

This is a *model* audit, NOT a second human signoff or a declaration of ASVS
conformance. Use per-ID findings, NEVER model-supplied summary counters.
The original four reports should be preserved in research/secondary-review/raw/.
"""
from __future__ import annotations
import argparse
import collections
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
IN=ROOT/"research/secondary-review/raw"
OUT=ROOT/"research/r2-secondary-model-review.json"
PARTS={
    "v1-v4":{1,2,3,4},
    "v5-v9":{5,6,7,8,9},
    "v10-v13":{10,11,12,13},
    "v14-v17":{14,15,16,17},
}
VERDICTS={"RELATED","BROAD","WRONG","GAP_OK"}


def build():
    source=json.loads((ROOT/"research/r2-asvs-index.json").read_text(encoding="utf-8"))
    authoritative={r["id"].replace("v5.0.0-","V"):r for r in source["records"]}
    expected=set(authoritative)
    combined={}
    batch=[]
    warnings=[]
    for tag,chapters in PARTS.items():
        path=IN/("wsb-second-review-"+tag+".json")
        raw=json.loads(path.read_text(encoding="utf-8"))
        ids=raw["coverage_ids"]
        expected_batch={r for r in expected if int(r[1:].split(".")[0]) in chapters}
        if len(ids)!=len(set(ids)) or set(ids)!=expected_batch:
            raise AssertionError(f"{tag}: source ID coverage incomplete or repeated")
        if raw["reviewed_count"]!=len(ids) or raw["each_id_once"] is not True:
            raise AssertionError(f"{tag}: explicit reviewed count/uniqueness mismatch")
        if raw["source_count"]!=len(ids):
            warnings.append({"batch":tag,"kind":"misreported_batch_source_count",
                             "model_reported":raw["source_count"],"actual":len(ids)})
        found=raw["findings"]
        found_ids=[x["id"] for x in found]
        if len(found_ids)!=len(set(found_ids)) or not set(found_ids)<=set(ids):
            raise AssertionError(f"{tag}: findings duplicated or out of batch")
        for record in found:
            if record["verdict"] not in (VERDICTS-{"RELATED"}):
                raise AssertionError(f"{tag}: illegal finding verdict")
        computed=collections.Counter(x["verdict"] for x in found)
        computed["RELATED"]=len(ids)-len(found)
        declared=raw["summary"]
        for outcome in sorted(VERDICTS):
            if computed[outcome]!=declared.get(outcome,0):
                warnings.append({"batch":tag,"kind":"model_summary_count_mismatch",
                                 "verdict":outcome,"model_reported":declared.get(outcome,0),
                                 "actual":computed[outcome]})
        flagged={x["id"]:x for x in found}
        for ident in ids:
            item=flagged.get(ident,{})
            combined[ident]={
                "id":"v5.0.0-"+ident[1:],
                "source_level":authoritative[ident]["level"],
                "chapter":"V"+str(int(ident[1:].split(".")[0])),
                "secondary_model_verdict":item.get("verdict","RELATED"),
                "model_reason":item.get("reason","Model reported conceptual relation without item-specific detailed rationale."),
                "existing_wsb":item.get("wsb_existing"),
                "model_suggested_correction":item.get("corrected_candidate_if_any"),
                "adjudication_status":"not_independently_human_signed",
            }
        batch.append({"batch":tag,"chapters":sorted(chapters),"coverage":len(ids),
                      "model_declared":declared,"recomputed":dict(computed),
                      "raw_path":str(path.relative_to(ROOT))})
    if set(combined)!={r.replace("v5.0.0-","V") for r in expected}:
        raise AssertionError("Combined model audit did not cover all official requirement IDs")
    # Persist in authoritative original source order for stable diffs.
    records=[combined[r["id"].replace("v5.0.0-","V")] for r in source["records"]]
    counts=dict(sorted(collections.Counter(x["secondary_model_verdict"] for x in records).items()))
    return {
        "status":"independent_model_advisory_review; not human signoff or security certification",
        "reviewer_type":"separate Codex CLI model sessions (read-only)",
        "review_source":"ASVS v5.0.0 source CSV, SHA1 blob 184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689",
        "reviewed_ids":len(records),
        "all_source_ids_present":True,
        "recomputed_verdict_counts":counts,
        "model_metadata_warnings":warnings,
        "batches":batch,
        "records":records,
    }


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    output=json.dumps(build(),ensure_ascii=False,indent=2)+"\n"
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8")!=output:
            raise AssertionError("Secondary model report is stale or invalid")
        print("PASS: secondary model review reproducible and ID-complete")
    else:
        OUT.write_text(output,encoding="utf-8")
        print("Normalized independent model findings with discrepancy warnings")
    report=json.loads(output)
    print("Verified source IDs",report["reviewed_ids"],"summary",report["recomputed_verdict_counts"])
    print("Metadata issues",report["model_metadata_warnings"])


if __name__=="__main__":
    main()
