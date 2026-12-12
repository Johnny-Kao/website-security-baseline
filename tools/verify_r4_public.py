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
    if set(counts) != {"observable", "indicator", "nonpublic_required"}:
        raise AssertionError(f"Unexpected R4 coverage classes: {counts}")
    if len(mapping) != 130 or not set(x for r in mapping for x in r["sources"]).issubset(SOURCES):
        raise AssertionError("R4 mapping incomplete or unused/unknown collector exists")
    if next(x for x in mapping if x["id"] == "B02")["sources"] != ["rdap"]:
        raise AssertionError("B02 must use actual RDAP observation, not generic DNS")

    mock = {
        "dns": {"status": "partial", "records": {"CAA": {"status": "no_answer", "values": []}}},
        "rdap": {"status": "collected", "events": [{"action": "expiration", "date": "2030"}]},
        "http": {"status": "collected", "http_status_code": 200,
                 "response_headers": {"strict-transport-security": None}},
        "tls": {"status": "collected"},
        "html": {"status": "collected", "resources": {}},
        "security_txt": {"status": "collected", "http_status_code": 404, "found": False},
        "robots_txt": {"status": "collected"}, "sitemap": {"status": "collected"},
        "legal_pages": {"status": "collected"}, "crawl": {"status": "not_attempted"},
        "artifacts": {"status": "not_attempted"},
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
    if (by["B05"]["evidence_state"] != "observed"
            or by["B02"]["evidence_state"] != "hint_only"
            or by["I01"]["evidence_state"] != "requires_auth"
            or by["D07"]["evidence_state"] != "observed"):
        raise AssertionError("Sample output status does not match collector provenance")
    modes = collections.Counter(item["external_assessment_mode"] for item in mapping)
    expected = {"public_passive": 27, "authorized_probe": 28, "authenticated_blackbox": 22,
                "external_clue": 32, "owner_required": 21}
    if modes != expected or report["summary"]["planned_modes"] != dict(sorted(expected.items())):
        raise AssertionError(f"External test plan not 130-ID complete or misclassified: {modes}")
    scope = report["summary"]["external_acceptance"]
    excluded = report["summary"]["excluded_from_external_denominator"]
    if (scope["denominator"] != 87
            or scope["implemented_source_paths"] != 87
            or scope["collector_attempted"] > 87
            or scope["authorized_probe_controls"] != 28
            or scope["active_probe_attempted"] != 0
            or scope["with_public_evidence"] + scope["without_public_evidence"] != 87
            or sum(scope["no_evidence_reasons"].values()) != scope["without_public_evidence"]
            or excluded != {"total": 43, "requires_auth": 22, "requires_owner": 21}):
        raise AssertionError("External acceptance must use 87-only denominator and exclude 43")
    print(f"PASS: R4 mapping for 130 controls ({counts['observable']} direct scopes, "
          f"{counts['indicator']} indicator scopes, {counts['nonpublic_required']} require nonpublic evidence)")
    print("PASS: external-scan research maps 130 IDs; 27 passive, 28 active, 22 auth, 32 clues, 21 owner-side")
    print("PASS: external acceptance separates source mapping, executed collection and evidence: 87 in scope, 43 excluded")
    print("PASS: synthetic offline report contains source references and no security verdict")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
