#!/usr/bin/env python3
"""One-command offline R2/R3 research-quality runner.

Fixed built-in commands, no user-defined shell execution, no target scanning.
Output is an *integrity report*, NOT a website security assessment.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
TASKS=[
    ("R2-secondary-review-coverage","tools/import_r2_secondary_review.py","--check"),
    ("R2-source-index-current","tools/rebuild_r2_semantics.py","--check"),
    ("R2-structure","tools/verify_r2.py"),
    ("R2-semantic-anchor","tools/verify_r2_semantics.py"),
    ("R2-negative-controls","tools/test_r2_guards.py"),
    ("R3-rules-current","tools/build_r3_rules.py","--check"),
    ("R3-model-review-coverage","tools/import_r3_secondary_review.py","--check"),
    ("R3-postfix-review-coverage","tools/import_r3_postfix_review.py","--check"),
    ("R3-final-review-adjudication","tools/verify_r3_review_closeout.py","--check"),
    ("R3-candidates-current","tools/build_r3_candidates.py","--check"),
    ("R3-rules-structure","tools/verify_r3_rules.py"),
    ("R3-semantic-regressions","tools/verify_r3_semantics.py"),
    ("R3-negative-controls","tools/test_r3_guards.py"),
    ("R4-public-coverage-and-output","tools/verify_r4_public.py"),
    ("Offline-unittests-R3-R4","-m","unittest","discover","-s","tests","-q")
]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,default=ROOT/"results"/"research-integrity.json")
    args=parser.parse_args()
    entries=[]
    for name,*rest in TASKS:
        proc=subprocess.run([sys.executable,*rest],cwd=ROOT,text=True,
                            capture_output=True,check=False,timeout=120)
        entries.append({"gate":name,"status":"PASS" if proc.returncode==0 else "FAIL",
                        "returncode":proc.returncode,
                        "log_excerpt":(proc.stdout+"\n"+proc.stderr)[-1800:]})
        print(f"{'PASS' if proc.returncode==0 else 'FAIL'}: {name}")
    status="PASS" if all(x["status"]=="PASS" for x in entries) else "FAIL"
    report={"report_type":"OFFLINE RESEARCH INTEGRITY, NOT SITE SECURITY",
            "generated_at":dt.datetime.now(dt.timezone.utc).isoformat(),
            "overall_status":status,"gate_count":len(entries),"gates":entries,
            "limitations":"Checks authored mapping and synthetic test behavior only. No website or ASVS clause compliance attested."}
    target=args.output.expanduser().resolve()
    if not target.is_relative_to((ROOT/"results").resolve()):
        raise ValueError("Quality-gate output must remain inside the gitignored results/ directory")
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print("Generated",target)
    return 0 if status=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
