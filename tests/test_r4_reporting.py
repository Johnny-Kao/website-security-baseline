"""Offline R4 per-control CSV export coverage and safety tests."""

from __future__ import annotations

import csv
import io
import json
import unittest

from r4_public.public import build_report
from r4_public.reporting import export_csv, resolve_pointer


class ReportingTests(unittest.TestCase):
    def fixture(self):
        return build_report("example.org", ["8.8.8.8"], {
            "http": {
                "status": "collected", "http_status_code": 301,
                "response_headers": {
                    "strict-transport-security": "max-age=100",
                    "content-security-policy": None,
                },
                "cookie_attributes": [],
            },
            "canonical": {
                "status": "collected", "hostname": "www.example.org",
                "http": {
                    "status": "collected", "http_status_code": 200,
                    "response_headers": {
                        "strict-transport-security": None,
                        "content-security-policy": "default-src 'self'",
                    },
                    "cookie_attributes": [
                        {"name": "__Host-session", "secure": True,
                         "value": "[REDACTED]"}
                    ],
                },
                "html": {
                    "status": "collected",
                    "resources": {"scripts": [{"url": "https://www.example.org/app.js"}]},
                },
            },
        }, collected_at="2026-12-12T00:00:00Z")

    def test_csv_lists_all_130_controls_and_real_evidence(self):
        report = self.fixture()
        csv_text = export_csv(report)
        reader = csv.DictReader(io.StringIO(csv_text))
        rows = list(reader)
        self.assertEqual(len(rows), 130)
        self.assertEqual(len({r["control_id"] for r in rows}), 130)
        by = {r["control_id"]: r for r in rows}
        self.assertIn("/collectors/http/response_headers/strict-transport-security = max-age=100",
                      by["D07"]["observations"])
        self.assertIn("/collectors/canonical/http/response_headers/strict-transport-security",
                      by["D07"]["observations"])
        self.assertIn("(explicitly absent on this HTTP response)", by["D07"]["observations"])
        self.assertIn("default-src 'self'", by["E01"]["observations"])
        self.assertIn("__Host-session", by["I07"]["observations"])
        self.assertNotIn("PASS", reader.fieldnames)
        self.assertNotIn("FAIL", reader.fieldnames)
        self.assertEqual(by["J02"]["evidence_state"], "requires_auth")
        self.assertEqual(by["O06"]["evidence_state"], "requires_owner")
        self.assertEqual(by["O06"]["observations"], "")
        self.assertEqual(by["I07"]["evidence_state"], "hint_only")
        self.assertEqual(by["J02"]["external_scope"], "false")
        self.assertEqual(by["D07"]["external_scope"], "true")
        self.assertEqual(by["D07"]["collection_attempted"], "true")
        self.assertEqual(by["D07"]["active_probe_attempted"], "false")
        self.assertEqual(by["O06"]["evidence_gap_reason"], "requires_owner")
        self.assertEqual(by["D07"]["evidence_gap_reason"], "")

    def test_external_only_csv_has_exactly_87_rows(self):
        report = self.fixture()
        rows = list(csv.DictReader(io.StringIO(export_csv(report, external_only=True))))
        self.assertEqual(len(rows), 87)
        self.assertTrue(all(row["external_scope"] == "true" for row in rows))
        self.assertFalse(any(row["evidence_state"] in {"requires_auth", "requires_owner"}
                             for row in rows))
        self.assertEqual(len({row["control_id"] for row in rows}), 87)

    def test_pointer_must_exist_even_if_null_value(self):
        report = self.fixture()
        found, value = resolve_pointer(report, "/collectors/http/response_headers/content-security-policy")
        self.assertTrue(found)
        self.assertIsNone(value)
        found, value = resolve_pointer(report, "/collectors/http/not-a-field")
        self.assertFalse(found)
        self.assertIsNone(value)
        by_id = next(x for x in report["controls"] if x["id"] == "D07")
        by_id["evidence_refs"].append("/collectors/phantom/never-observed")
        with self.assertRaisesRegex(ValueError, "Broken R4 evidence pointer"):
            export_csv(report)

    def test_formula_injection_is_defanged(self):
        report = self.fixture()
        report["controls"][0]["requirement"] = "=HYPERLINK(\"https://evil.invalid\",\"click\")"
        report["controls"][1]["requirement"] = "  +SUM(1,1)"
        rows = list(csv.DictReader(io.StringIO(export_csv(report))))
        self.assertTrue(rows[0]["requirement"].startswith("'="))
        self.assertTrue(rows[1]["requirement"].startswith("'  +"))


if __name__ == "__main__":
    unittest.main()
