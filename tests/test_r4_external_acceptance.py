"""R4 external-only denominator, execution/evidence metrics, and crawl discovery.

All fixtures are synthetic. No network calls are made.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from r4_public import build_report, load_mapping
from r4_public.public import _artifacts, _crawl


class ExternalAcceptanceTests(unittest.TestCase):
    def test_scope_is_87_external_with_43_excluded(self):
        mapping = load_mapping()
        self.assertEqual(len(mapping), 130)
        report = build_report("example.org", ["8.8.8.8"], {},
                              collected_at="2026-12-12T00:00:00Z")
        summary = report["summary"]
        acceptance = summary["external_acceptance"]
        self.assertEqual(acceptance["denominator"], 87)
        self.assertEqual(acceptance["implemented_source_paths"], 87)
        self.assertEqual(acceptance["collector_attempted"], 0)
        self.assertEqual(acceptance["with_public_evidence"], 0)
        self.assertEqual(acceptance["without_public_evidence"], 87)
        self.assertEqual(acceptance["execution_coverage_percent"], 0.0)
        self.assertEqual(acceptance["evidence_coverage_percent"], 0.0)
        self.assertEqual(acceptance["active_probe_attempted"], 0)
        self.assertEqual(acceptance["authorized_probe_controls"], 28)
        self.assertEqual(acceptance["no_evidence_reasons"], {"not_requested": 87})
        self.assertEqual({key: mode["controls"] for key, mode in
                          acceptance["by_mode"].items()},
                         {"authorized_probe": 28, "external_clue": 32, "public_passive": 27})
        self.assertEqual(summary["excluded_from_external_denominator"],
                         {"total": 43, "requires_auth": 22, "requires_owner": 21})
        self.assertEqual(sum(row["external_scope"] for row in report["controls"]), 87)
        self.assertEqual(sum(not row["external_scope"] for row in report["controls"]), 43)
        self.assertTrue(all(not row["collection_attempted"] for row in report["controls"]))

    def test_implemented_attempted_and_observed_are_distinct(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "rdap": {"status": "error", "reason": "source_unavailable"},
            "http": {
                "status": "collected", "http_status_code": 200,
                "response_headers": {
                    "strict-transport-security": None,
                    "content-security-policy": "default-src 'self'",
                },
                "cookie_attributes": [],
            },
            "public_hints": {
                "status": "collected", "links": {"status": []},
            },
            "authorized_probes": {"status": "not_attempted"},
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["B02"]["evidence_state"], "no_evidence")
        self.assertEqual(by["B02"]["evidence_gap_reason"], "source_error")
        self.assertTrue(by["B02"]["collection_attempted"])
        self.assertEqual(by["O03"]["evidence_gap_reason"], "no_matching_public_field")
        self.assertTrue(by["O03"]["collection_attempted"])
        self.assertEqual(by["C01"]["evidence_gap_reason"], "not_requested")
        self.assertFalse(by["C01"]["collection_attempted"])
        self.assertEqual(by["D07"]["evidence_state"], "observed")
        self.assertIsNone(by["D07"]["evidence_gap_reason"])
        self.assertEqual(by["I01"]["evidence_gap_reason"], "requires_auth")
        self.assertEqual(by["O06"]["evidence_gap_reason"], "requires_owner")
        acceptance = report["summary"]["external_acceptance"]
        self.assertEqual(acceptance["with_public_evidence"] +
                         acceptance["without_public_evidence"], 87)
        self.assertEqual(sum(acceptance["no_evidence_reasons"].values()),
                         acceptance["without_public_evidence"])
        self.assertEqual(sum(mode["with_public_evidence"] for mode in
                             acceptance["by_mode"].values()),
                         acceptance["with_public_evidence"])
        self.assertEqual(sum(mode["collector_attempted"] for mode in
                             acceptance["by_mode"].values()),
                         acceptance["collector_attempted"])
        self.assertEqual(report["summary"]["security_verdicts"], "not_computed")

    def test_crawled_links_feed_reusable_public_hints_and_real_header_evidence(self):
        root = {
            "status": "collected",
            "resources": {"links": [{"url": "https://example.org/about", "text": "About"}]},
        }

        def fetch(host, ip, path, *, secure, timeout, max_bytes):
            self.assertEqual((host, path, secure), ("example.org", "/about", True))
            return ({
                "status": "collected", "http_status_code": 200,
                "response_headers": {
                    "content-type": "text/html",
                    "content-security-policy": None,
                    "server": "nginx",
                },
                "bytes_read": 220,
                "body_truncated": False,
            }, None,
                b'<html><a href="/status">Service status</a>'
                b'<a href="/security-advisories">Security advisories</a>'
                b'<a href="/subprocessors">Subprocessor list</a>'
                b'<script src="/wp-content/plugins/sample-plugin/app.js"></script>'
                b'</html>')

        with patch("r4_public.public._fetch", side_effect=fetch) as mocked:
            crawl = _crawl("example.org", "8.8.8.8", root, {"same_host_urls": []},
                           pages=2, timeout=2, request_budget=4)
        self.assertEqual(mocked.call_count, 1)
        self.assertEqual(crawl["status"], "collected")
        self.assertEqual(len(crawl["pages"]), 1)
        self.assertIn("https://example.org/status", crawl["public_hints"]["links"]["status"])
        self.assertIn("https://example.org/security-advisories",
                      crawl["public_hints"]["links"]["advisories"])
        self.assertIn("sample-plugin", crawl["public_hints"]["technology"]["plugin_path_hints"])
        self.assertEqual(crawl["header_observations"]["content-security-policy"],
                         [{"path": "/about", "value": None}])
        report = build_report("example.org", ["8.8.8.8"], {
            "crawl": crawl, "http": {"status": "not_attempted"},
            "public_hints": {"status": "not_attempted"},
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["O03"]["evidence_refs"],
                         ["/collectors/crawl/public_hints/links/status"])
        self.assertEqual(by["P06"]["evidence_state"], "hint_only")
        self.assertEqual(by["H04"]["evidence_state"], "hint_only")
        self.assertEqual(by["E01"]["evidence_state"], "observed")
        self.assertEqual(by["E01"]["evidence_refs"],
                         ["/collectors/crawl/header_observations/content-security-policy"])

    def test_single_active_probe_never_marks_other_controls_attempted(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "authorized_probes": {
                "status": "collected",
                "by_control": {
                    "C01": [{"status": "collected", "tcp_connected": True, "port": 443}],
                    "F01": [{"status": "error", "error_class": "TimeoutError"}],
                },
            },
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["C01"]["source_attempts"]["authorized_probes"], "collected")
        self.assertTrue(by["C01"]["collection_attempted"])
        self.assertTrue(by["C01"]["active_probe_attempted"])
        self.assertEqual(by["C01"]["evidence_state"], "hint_only")
        self.assertEqual(by["F01"]["source_attempts"]["authorized_probes"], "error")
        self.assertEqual(by["F01"]["evidence_gap_reason"], "source_error")
        self.assertTrue(by["F01"]["active_probe_attempted"])
        self.assertEqual(by["C02"]["source_attempts"]["authorized_probes"], "not_attempted")
        self.assertFalse(by["C02"]["collection_attempted"])
        self.assertFalse(by["C02"]["active_probe_attempted"])
        self.assertEqual(by["C02"]["evidence_gap_reason"], "not_requested")
        self.assertEqual(report["summary"]["external_acceptance"]["active_probe_attempted"], 2)

    def test_empty_or_unfetched_candidates_are_not_attempted(self):
        empty = {"status": "collected",
                 "resources": {"links": [], "stylesheets": [], "scripts": []}}
        with patch("r4_public.public._fetch", side_effect=AssertionError("no requests")):
            crawl = _crawl("example.org", "8.8.8.8", empty, {"same_host_urls": []},
                           pages=3, timeout=2, request_budget=5)
            assets = _artifacts("example.org", "8.8.8.8", empty, enabled=True,
                                byte_cap=2048, timeout=2, request_budget=5)
        self.assertEqual(crawl["status"], "not_attempted")
        self.assertEqual(assets["status"], "not_attempted")
        report = build_report("example.org", ["8.8.8.8"], {
            "crawl": crawl, "artifacts": assets,
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["O03"]["evidence_gap_reason"], "not_requested")
        self.assertEqual(by["F08"]["evidence_gap_reason"], "not_requested")


if __name__ == "__main__":
    unittest.main()
