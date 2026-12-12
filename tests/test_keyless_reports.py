import json
import subprocess
import unittest
from unittest.mock import Mock

from tools.import_keyless_reports import lighthouse, certificate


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


if __name__ == "__main__":
    unittest.main()
