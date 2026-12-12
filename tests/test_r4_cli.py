"""Offline public CLI contract tests: no actual internet requests."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from r4_public.__main__ import main
from r4_public.mapping import ROOT
from r4_public.public import build_report


class PublicCliTests(unittest.TestCase):
    def test_offline_130_coverage_listing_never_collects(self):
        out = io.StringIO()
        with patch.object(sys, "argv", ["r4_public", "--list-coverage"]), \
             patch("r4_public.__main__.collect_public", side_effect=AssertionError("network forbidden")), \
             contextlib.redirect_stdout(out):
            self.assertEqual(main(), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["count"], 130)

    def test_explicit_authorization_required_before_any_collection(self):
        with patch.object(sys, "argv", ["r4_public", "--target", "example.org"]), \
             patch("r4_public.__main__.collect_public", side_effect=AssertionError("network forbidden")), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 2)

    def test_cli_report_written_under_gitignored_results_only(self):
        fixture = build_report("example.org", ["8.8.8.8"], {
            "http": {
                "status": "collected",
                "http_status_code": 200,
                "response_headers": {"strict-transport-security": None}
            }
        }, collected_at="2026-12-12T00:00:00Z")
        (ROOT / "results").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "results") as directory:
            report_path = Path(directory) / "synthetic.json"
            out = io.StringIO()
            with patch.object(sys, "argv", [
                "r4_public", "--target", "example.org", "--ack-authorized",
                "--output", str(report_path)
            ]), patch("r4_public.__main__.collect_public", return_value=fixture), \
                 contextlib.redirect_stdout(out):
                self.assertEqual(main(), 0)
            result = json.loads(report_path.read_text(encoding="utf-8"))
            import csv
            csv_path = report_path.with_suffix(".csv")
            self.assertTrue(csv_path.is_file())
            with csv_path.open(newline="", encoding="utf-8") as input_file:
                self.assertEqual(len(list(csv.DictReader(input_file))), 130)
            external_path = report_path.with_name(report_path.stem + "-external-87.csv")
            self.assertTrue(external_path.is_file())
            with external_path.open(newline="", encoding="utf-8") as input_file:
                self.assertEqual(len(list(csv.DictReader(input_file))), 87)
            self.assertEqual(result["summary"]["total_controls"], 130)
            self.assertEqual(result["summary"]["external_acceptance"]["denominator"], 87)
            self.assertIn("Evidence state counts:", out.getvalue())
            self.assertIn("Saved 130-control evidence table:", out.getvalue())
            self.assertIn("External-only (87):", out.getvalue())
            self.assertIn("Authorized active probe controls actually executed: 0/28",
                          out.getvalue())
            self.assertNotIn("Collection status counts:", out.getvalue())

    def test_refuses_output_outside_private_results_directory(self):
        with patch.object(sys, "argv", [
            "r4_public", "--target", "example.org", "--ack-authorized",
            "--output", "/tmp/should-never-write.json"
        ]), patch("r4_public.__main__.collect_public",
                  side_effect=AssertionError("network forbidden")), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
