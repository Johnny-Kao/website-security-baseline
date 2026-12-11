#!/usr/bin/env python3
"""Negative, offline tests for R2 quality gates, including source integrity.

All mutations occur inside a TemporaryDirectory; the real research repo is
never modified. Requires only Python 3.10+. Optional --csv accepts the original
ASVS v5.0.0 CSV obtained independently from the version-pinned official URL.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(repo: Path, script: str, *args: str) -> int:
    r = subprocess.run(
        [sys.executable, str(repo / "tools" / script), *args],
        cwd=repo, capture_output=True, text=True, check=False,
    )
    return r.returncode


def altered(path: Path, mutation, expected_script: str, *args: str, repo: Path):
    before = path.read_bytes()
    try:
        mutation(path)
        if run(repo, expected_script, *args) == 0:
            raise AssertionError(f"Quality gate missed mutation: {path.name} / {expected_script}")
    finally:
        path.write_bytes(before)
    print(f"PASS: {expected_script} rejects modified {path.name}")


def write_json(path: Path, transform):
    data = json.loads(path.read_text(encoding="utf-8"))
    transform(data)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path, help="optional official ASVS v5.0.0 English CSV")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="wsb-r2-qa-") as temp:
        repo = Path(temp) / "repo"
        shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        map_file = repo / "research/r2-asvs-345-disposition.json"
        curated = repo / "research/r2-asvs-curation-v1-v5.tsv"

        def corrupt_semantics(path: Path):
            def modify(data):
                candidate = next(x for x in data["records"] if x["id"] == "v5.0.0-1.2.1")
                candidate["wsb_candidates"] = ["I07"]
            write_json(path, modify)

        altered(map_file, corrupt_semantics, "verify_r2_semantics.py", repo=repo)
        altered(map_file, corrupt_semantics, "rebuild_r2_semantics.py", "--check", repo=repo)

        def corrupt_hash(path: Path):
            def modify(data):
                data["records"][0]["source_requirement_sha256"] = "0" * 64
            write_json(path, modify)

        altered(map_file, corrupt_hash, "verify_r2.py", repo=repo)

        def corrupt_assurance(path: Path):
            def modify(data):
                candidate = next(x for x in data["records"] if x["source_level"] == 3)
                candidate["assurance_tier"] = "L1"
            write_json(path, modify)

        altered(map_file, corrupt_assurance, "verify_r2.py", repo=repo)

        def corrupt_curated(path: Path):
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace("V1.2.1|K10|", "V1.2.1|I07|", 1), encoding="utf-8")

        altered(curated, corrupt_curated, "rebuild_r2_semantics.py", "--check", repo=repo)

        if args.csv:
            original = args.csv.read_bytes()
            official = Path(temp) / "modified-official.csv"
            official.write_bytes(original.replace(b"Verify that", b"Altered that", 1))
            if run(repo, "verify_asvs_official_source.py", "--csv", str(official)) == 0:
                raise AssertionError("Official source digest validator accepted modified CSV")
            print("PASS: official source verifier rejects modified ASVS CSV")

    print("PASS: all negative controls rejected as intended; original repository unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
