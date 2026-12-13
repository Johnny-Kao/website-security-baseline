import json
import sys
import tempfile
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock

from tools.import_keyless_reports import (lighthouse, certificate, mdn_observatory,
    owasp_reference, attach_annex, axe_report, pa11y_report, nu_report)


class KeylessReports(unittest.TestCase):
    def report(self):
        return {"lighthouseVersion": "13.0.0",
                "finalDisplayedUrl": "https://example.invalid/page?private=value",
                "audits": {"example": {"details": {"secret": "never-export"}}},
                "categories": {"performance": {"score": 0.8},
                               "best-practices": {"score": 0.9}}}

    def test_lighthouse_selected_fields(self):
        result = lighthouse(json.dumps(self.report()).encode())
        self.assertEqual(result["origin"], "https://example.invalid")
        self.assertEqual(result["category_scores"]["performance"], 0.8)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("never-export", json.dumps(result))

    def test_bad_report(self):
        with self.assertRaises(ValueError):
            lighthouse(b"{}")

    def test_invalid_scores(self):
        report = self.report()
        report["categories"]["performance"]["score"] = True
        result = lighthouse(json.dumps(report).encode())
        self.assertNotIn("performance", result["category_scores"])

    def test_reject_private_key(self):
        runner = Mock()
        with self.assertRaises(ValueError):
            certificate(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", runner=runner)
        runner.assert_not_called()

    def test_real_openssl_offline(self):
        # Create a temporary synthetic public certificate; no network access.
        generated = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-subj", "/CN=example.invalid", "-days", "1", "-keyout", "/dev/null"],
            capture_output=True, check=True, timeout=20).stdout
        result = certificate(generated)
        self.assertEqual(result["status"], "imported")
        self.assertIn("notBefore", result)
        self.assertIn("notAfter", result)
        self.assertEqual(len(result["sha256_fingerprint"].split(":")), 32)


class AdditionalAdapters(unittest.TestCase):
    def test_mdn_cli_and_v2(self):
        for value in ({"scan": {"algorithmVersion": 4, "error": None, "responseHeaders": {"private": "never-export"}}},
                      {"algorithm_version": 4, "error": None}):
            result = mdn_observatory(json.dumps(value).encode())
            self.assertEqual(result["algorithm_version"], 4)
            self.assertEqual(result["status"], "imported")
            self.assertNotIn("never-export", json.dumps(result))

    def test_mdn_error_and_invalid(self):
        self.assertEqual(mdn_observatory(b'{"error":"private"}')["status"], "error")
        with self.assertRaises(ValueError):
            mdn_observatory(b'{}')

    def test_owasp_reference_not_observation(self):
        data = b'{"headers":[{"name":"X-Synthetic","value":"synthetic"},{"name":"x-synthetic","value":"another"}]}'
        result = owasp_reference(data)
        self.assertEqual(result["scope"], "reference_only")
        self.assertEqual(result["reference_header_count"], 1)

    def test_owasp_invalid(self):
        with self.assertRaises(ValueError):
            owasp_reference(b'{"headers":[{"name":"invalid name","value":"x"}]}')

    def test_annex_preserves_controls(self):
        report = {"summary": {"total_controls": 130}, "controls": [{"id": str(i)} for i in range(130)]}
        result = attach_annex(report, [{"source": "synthetic"}])
        self.assertEqual(result["controls"], report["controls"])
        self.assertEqual(result["summary"], report["summary"])
        self.assertNotIn("offline_external_annex", report)
        with self.assertRaises(ValueError):
            attach_annex(result, [])
        with self.assertRaises(ValueError):
            attach_annex({}, [])


class UpstreamCompatibility(unittest.TestCase):
    def test_upstream_projections_and_cli_annex(self):
        fixture = Path(__file__).parent / "fixtures" / "keyless_upstream_projections.json"
        items = {item["repository"]: item for item in json.loads(fixture.read_text())["fixtures"]}
        lh = items["GoogleChrome/lighthouse"]["data"]
        mdn = items["mdn/mdn-http-observatory"]["data"]
        owasp = items["OWASP/secure-headers-project"]["data"]
        self.assertEqual(lighthouse(json.dumps(lh).encode())["version"], lh["lighthouseVersion"])
        self.assertEqual(owasp_reference(json.dumps(owasp).encode())["reference_header_count"], 13)
        for sample in mdn:
            self.assertEqual(mdn_observatory(json.dumps(sample).encode())["algorithm_version"], 4)
        report = {"summary": {"total_controls": 130},
                  "controls": [{"id": str(i)} for i in range(130)]}
        script = Path(__file__).resolve().parents[1] / "tools" / "import_keyless_reports.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, data in (("lh", lh), ("mdn", mdn[0]), ("owasp", owasp), ("report", report)):
                (root / name).write_text(json.dumps(data), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(script),
                "--lighthouse-json", str(root / "lh"),
                "--mdn-json", str(root / "mdn"),
                "--owasp-reference-json", str(root / "owasp"),
                "--r4-report-json", str(root / "report")],
                capture_output=True, check=True, timeout=15)
            result = json.loads(proc.stdout)
        self.assertEqual(result["summary"], report["summary"])
        self.assertEqual(result["controls"], report["controls"])
        self.assertEqual(len(result["offline_external_annex"]["observations"]), 3)
        self.assertTrue(all(item["status"] == "imported" for item in
                            result["offline_external_annex"]["observations"]))


class QualityReportTests(unittest.TestCase):
    def test_axe_counts_only(self):
        data = b'{"passes":[{}],"violations":[{"nodes":[{"html":"private"}]}],"incomplete":[],"inapplicable":[{}]}'
        result = axe_report(data)
        self.assertEqual(result["counts"], {"passes": 1, "violations": 1, "incomplete": 0, "inapplicable": 1})
        self.assertEqual(result["scope"], "website_quality_only")
        self.assertNotIn("private", json.dumps(result))

    def test_pa11y_formats(self):
        issues = [{"type": "error", "context": "private"}, {"type": "notice"}]
        for doc in (issues, {"issues": issues}):
            result = pa11y_report(json.dumps(doc).encode())
            self.assertEqual(result["counts"], {"error": 1, "warning": 0, "notice": 1})
            self.assertNotIn("private", json.dumps(result))

    def test_nu_counts(self):
        result = nu_report(b'{"messages":[{"type":"error","extract":"private"},{"type":"non-document-error"}]}')
        self.assertEqual(result["counts"], {"info": 0, "error": 1, "non-document-error": 1})
        self.assertNotIn("private", json.dumps(result))

    def test_empty_distinct_from_invalid(self):
        self.assertEqual(pa11y_report(b'[]')["counts"]["error"], 0)
        for adapter in (axe_report, pa11y_report, nu_report):
            with self.subTest(adapter=adapter.__name__), self.assertRaises(ValueError):
                adapter(b'{}')

    def test_unknown_message_type(self):
        for adapter, data in ((pa11y_report, b'[{"type":"unknown"}]'),
                              (nu_report, b'{"messages":[{"type":"unknown"}]}')):
            with self.subTest(adapter=adapter.__name__), self.assertRaises(ValueError):
                adapter(data)


if __name__ == "__main__":
    unittest.main()
