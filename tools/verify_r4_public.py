#!/usr/bin/env python3
"""R4 Public Mode offline coverage and output-contract QC: never query a host."""

from __future__ import annotations

import collections

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from r4_public import build_report, load_mapping  # noqa: E402
from r4_public.mapping import SOURCES  # noqa: E402


def main():
    mapping = load_mapping()
    counts = collections.Counter(item["public_coverage"] for item in mapping)
    if counts != {"observable": 10, "indicator": 24, "not_covered_v0_1": 96}:
        raise AssertionError(f"Unexpected R4 coverage; review per-control mapping: {counts}")
    if len(mapping) != 130 or set(x for r in mapping for x in r["sources"]) != SOURCES:
        raise AssertionError("R4 mapping incomplete or unused/unknown collector exists")

    mock = {
        "dns": {"status": "partial", "records": {}},
        "http": {"status": "collected", "response_headers": {}},
        "tls": {"status": "collected"},
        "html": {"status": "collected", "resources": {}},
        "security_txt": {"status": "collected", "http_status_code": 404, "found": False},
        "http_redirect": {"status": "not_attempted"},
    }
    report = build_report("synthetic.example.org", ["8.8.8.8"], mock,
                          collected_at="2026-12-12T00:00:00Z")
    if report["summary"]["total_controls"] != 130:
        raise AssertionError("Report does not contain all control IDs")
    if report["summary"]["security_verdicts"] != "not_computed":
        raise AssertionError("Security verdict is prohibited in R4")
    if any("pass_condition" in row or "verdict" in row or "finding" in row
           for row in report["controls"]):
        raise AssertionError("No R3 security pass/fail policy may leak into R4 output")
    by = {x["id"]: x for x in report["controls"]}
    if (by["B05"]["collection_status"] != "not_attempted"
            or by["I01"]["collection_status"] != "not_implemented"
            or by["D07"]["collection_status"] != "collected"):
        raise AssertionError("Sample output status does not match collector provenance")
    modes = collections.Counter(item["external_assessment_mode"] for item in mapping)
    expected = {"public_passive": 27, "authorized_probe": 28, "authenticated_blackbox": 22,
                "external_clue": 32, "owner_required": 21}
    if modes != expected or report["summary"]["proposed_external_modes"] != dict(sorted(expected.items())):
        raise AssertionError(f"External test plan not 130-ID complete or misclassified: {modes}")
    print(f"PASS: R4 coverage for 130 controls ({counts['observable']} observable, "
          f"{counts['indicator']} indicators, {counts['not_covered_v0_1']} not implemented in v0.1)")
    print("PASS: external-scan research maps 130 IDs; 27 passive, 28 active, 22 auth, 32 clues, 21 owner-side")
    print("PASS: synthetic offline report contains source references and no security verdict")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
