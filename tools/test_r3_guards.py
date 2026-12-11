#!/usr/bin/env python3
"""Negative contract tests in an isolated temporary copy of the research repo."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def check(repo,script,*args):
    return subprocess.run([sys.executable,str(repo/"tools"/script),*args],
                          cwd=repo,capture_output=True,text=True,check=False).returncode


def test_mutation(repo,path,mutate,checker,*args):
    before=path.read_bytes()
    try:
        mutate(path)
        if check(repo,checker,*args)==0:
            raise AssertionError(f"Quality gate did not reject {path.name} mutation")
    finally:
        path.write_bytes(before)
    print(f"PASS: {checker} rejected invalid {path.name}")


def alter_json(path,edit):
    payload=json.loads(path.read_text(encoding="utf-8"))
    edit(payload)
    path.write_text(json.dumps(payload,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")


def main():
    with tempfile.TemporaryDirectory(prefix="wsb-r3-guards-") as tmp:
        repo=Path(tmp)/"repo"
        shutil.copytree(ROOT,repo,ignore=shutil.ignore_patterns(".git","__pycache__","*.pyc"))
        catalog=repo/"controls/r3-acceptance-rules.json"
        proposed=repo/"controls/r3-candidate-rules.json"
        ts=repo/"controls/r3-acceptance-a-d.tsv"
        test_mutation(repo,catalog,
                      lambda p:alter_json(p,lambda d:d["rules"][0].update(pass_condition="always safe")),
                      "build_r3_rules.py","--check")
        test_mutation(repo,catalog,
                      lambda p:alter_json(p,lambda d:d["rules"][0].update(required_evidence="")),
                      "verify_r3_rules.py")
        test_mutation(repo,catalog,
                      lambda p:alter_json(p,lambda d:d["rules"][0].update(source_pointers={"ASVS":["fake"]})),
                      "verify_r3_rules.py")
        test_mutation(repo,catalog,
                      lambda p:alter_json(p,lambda d:next(x for x in d["rules"] if x["id"]=="C06").update(
                          pass_condition="Formally accepted nondeployment of WAF is an automatic PASS")),
                      "verify_r3_semantics.py")
        test_mutation(repo,catalog,
                      lambda p:alter_json(p,lambda d:next(x for x in d["rules"] if x["id"]=="J07").update(
                          source_basis={"kind":"unverified_ASVS_compliance"})),
                      "verify_r3_rules.py")
        test_mutation(repo,proposed,
                      lambda p:alter_json(p,lambda d:next(x for x in d["rules"] if x["id"]=="B08").update(scored=True)),
                      "verify_r3_rules.py")
        test_mutation(repo,ts,
                      lambda p:p.write_text(p.read_text(encoding="utf-8").replace("A01|all scoped sites|","A01|all scoped sites altered|",1),
                                          encoding="utf-8"),
                      "build_r3_rules.py","--check")
    print("PASS: seven R3 negative guard cases; original repository unchanged")


if __name__=="__main__":
    main()
