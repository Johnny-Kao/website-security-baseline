"""Offline R4 hosted GitHub summary and gap-triage regression tests."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from r4_public.public import build_report
from tools.report_r4_github import (
    classify, main, missing_rows, render_csv, render_markdown, validate,
)


def fixture() -> dict:
    return build_report("example.org", ["8.8.8.8"], {
        "rdap": {"status": "error", "reason": "rate_limited"},
        "http": {
            "status": "collected", "http_status_code": 200,
            "response_headers": {
                "strict-transport-security": None,
                "content-security-policy": None,
            },
            "cookie_attributes": [],
        },
        "public_hints": {"status": "collected", "links": {"status": []}},
        "reputation_feed": {"status": "not_attempted"},
        "authorized_probes": {"status": "not_attempted", "by_control": {}},
    }, collected_at="2026-12-12T00:00:00Z")


class HostedR4SummaryTests(unittest.TestCase):
    def test_exact_87_scope_and_nonpublic_exclusion(self):
        report = fixture()
        acceptance = validate(report)
        gaps = missing_rows(report)
        self.assertEqual(acceptance["denominator"], 87)
        self.assertEqual(len(gaps), acceptance["without_public_evidence"])
        self.assertEqual(len({row["control_id"] for row in gaps}), len(gaps))
        self.assertNotIn("J02", [row["control_id"] for row in gaps])
        self.assertNotIn("O06", [row["control_id"] for row in gaps])
        self.assertTrue(all(row["external_mode"] in (
            "public_passive", "external_clue", "authorized_probe"
        ) for row in gaps))

    def test_missing_sources_have_actionable_accurate_reason(self):
        gaps = {row["control_id"]: row for row in missing_rows(fixture())}
        self.assertEqual(gaps["C01"]["triage_category"], "active_probe_not_run")
        self.assertEqual(gaps["B06"]["triage_category"], "public_feed_not_provided")
        self.assertEqual(gaps["B02"]["triage_category"], "source_error")
        self.assertEqual(gaps["O03"]["triage_category"], "no_matching_public_field")
        self.assertIn("third-party", gaps["C01"]["safe_next_action"])
        self.assertEqual(classify({
            "external_assessment_mode": "external_clue",
            "evidence_gap_reason": "not_requested",
            "source_attempts": {}
        })[0], "source_not_requested")

    def test_summary_never_prints_raw_observation_or_secrets(self):
        report = fixture()
        report["collectors"]["http"]["raw_untrusted_token"] = "SECRET_VALUE_NEVER_PRINT"
        markdown = render_markdown(report)
        self.assertIn("## Missing-evidence controls and next action", markdown)
        self.assertIn("| C01 | authorized_probe |", markdown)
        self.assertIn("| B02 | public_passive |", markdown)
        self.assertIn("Active probe controls executed | 0/28", markdown)
        self.assertNotIn("SECRET_VALUE_NEVER_PRINT", markdown)
        csv_text = render_csv(missing_rows(report))
        csv_rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(csv_rows),
                         report["summary"]["external_acceptance"]["without_public_evidence"])
        self.assertIn("safe_next_action", csv_rows[0])
        self.assertNotIn("SECRET_VALUE_NEVER_PRINT", csv_text)

    def test_rejects_invalid_totals_or_broken_evidence_refs(self):
        report = fixture()
        report["summary"]["external_acceptance"]["with_public_evidence"] += 1
        with self.assertRaises(ValueError):
            validate(report)
        report = fixture()
        for row in report["controls"]:
            if row["id"] == "D07":
                row["evidence_refs"].append("/collectors/not-a-source/field")
        with self.assertRaises(ValueError):
            validate(report)
        report = fixture()
        report["summary"]["external_acceptance"]["active_probe_attempted"] = 1
        with self.assertRaises(ValueError):
            validate(report)

    def test_cli_generates_summary_and_csv_in_temporary_ci_fixture(self):
        report = fixture()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            report_path = base / "r4-hosted-report.json"
            summary_path = base / "r4-hosted-summary.md"
            triage_path = base / "r4-hosted-gap-triage.csv"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            self.assertEqual(main([
                "--report", str(report_path),
                "--summary", str(summary_path),
                "--triage-csv", str(triage_path),
            ]), 0)
            self.assertIn("Missing-evidence", summary_path.read_text(encoding="utf-8"))
            with triage_path.open(encoding="utf-8", newline="") as source:
                self.assertEqual(len(list(csv.DictReader(source))),
                                 report["summary"]["external_acceptance"]["without_public_evidence"])


if __name__ == "__main__":
    unittest.main()
