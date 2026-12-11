#!/usr/bin/env python3
"""Validate the ASVS v5.0.0 source snapshot against exact version-pinned hashes.

The manifest stores each official requirement ID, level, section and SHA-256 of
the source requirement text, without redistributing OWASP requirement prose.
The --csv check is independent of curated mapping and can detect source drift.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "research/r2-asvs-source-hashes.json"
EXPECTED_BLOB = "184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689"


def official_rows(raw: bytes):
    actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if actual_blob != EXPECTED_BLOB:
        raise AssertionError(f"ASVS source Git blob changed: {actual_blob}")
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    items = []
    for r in reader:
        items.append({
            "id": "v5.0.0-" + r["req_id"][1:],
            "level": int(r["L"]),
            "section": r["section_id"],
            "description_sha256": hashlib.sha256(r["req_description"].encode("utf-8")).hexdigest(),
        })
    if len(items) != 345 or len({r["id"] for r in items}) != 345:
        raise AssertionError("ASVS requirement inventory is incomplete")
    return items


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=Path, required=True, help="official ASVS 5.0.0 English CSV")
    parser.add_argument("--create", action="store_true", help="initialize frozen source manifest; requires official blob check")
    args = parser.parse_args()
    raw = args.csv.read_bytes()
    items = official_rows(raw)
    manifest = {
        "source": "OWASP ASVS v5.0.0, official English CSV",
        "source_url": "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv",
        "git_blob_sha1": EXPECTED_BLOB,
        "csv_sha256": hashlib.sha256(raw).hexdigest(),
        "text_digest_rule": "SHA256 of exact UTF-8 req_description field after csv.DictReader parsing",
        "items": items,
    }
    if args.create:
        if MANIFEST.exists():
            raise AssertionError(f"Refusing to overwrite existing source manifest: {MANIFEST}")
        MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print("Created source manifest from verified official Git blob")
    else:
        if not MANIFEST.exists():
            raise AssertionError("Frozen source manifest missing")
        stored = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if stored != manifest:
            raise AssertionError("Official ASVS CSV does not match frozen requirement hashes and metadata")
        print("PASS — verified ASVS official Git blob, CSV SHA256, 345 individual source text digests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
