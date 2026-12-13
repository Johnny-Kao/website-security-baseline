import json
import subprocess
import unittest
from unittest.mock import Mock

from tools.import_keyless_reports import lighthouse, certificate, mdn_observatory, owasp_reference, attach_annex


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


if __name__ == "__main__":
    unittest.main()
