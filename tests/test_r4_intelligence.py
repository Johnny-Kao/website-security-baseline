"""Offline synthetic CT / archive / public feed regression tests."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from r4_public.intelligence import (
    collect_archive, collect_ct, collect_intel, load_local_feed
)
from r4_public.public import build_report


class PublicIntelligenceTests(unittest.TestCase):
    def test_ct_filters_unrelated_names_and_never_stores_cert_json(self):
        certs = [
            {"id": 1, "name_value": "example.org\nwww.example.org\n*.example.org"},
            {"id": 2, "name_value": "notexample.org\nmalicious.example.net"},
            {"id": 3, "name_value": "a.b.example.org"}
        ]
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200, "body_truncated": False},
            json.dumps(certs).encode()
        )) as request:
            observed = collect_ct("example.org", timeout=2)
        self.assertEqual(observed["matching_names"], [
            "a.b.example.org", "example.org", "www.example.org"
        ])
        self.assertNotIn("notexample.org", json.dumps(observed))
        self.assertEqual(request.call_args.args[0], "crt.sh")
        self.assertNotIn("name_value", observed)

    def test_ct_falls_back_to_official_certspotter_only_if_crtsh_failed(self):
        certs = [
            {"dns_names": ["example.org", "www.example.org", "*.a.example.org"]},
            {"dns_names": ["notexample.org", "other.com"]},
        ]
        calls = []
        def request(host, path, timeout):
            calls.append((host, path))
            if host == "crt.sh":
                return {"status": "collected", "http_status_code": 502,
                        "body_truncated": False}, b""
            self.assertEqual(host, "api.certspotter.com")
            return {"status": "collected", "http_status_code": 200,
                    "body_truncated": False}, json.dumps(certs).encode()

        with patch("r4_public.intelligence._request", side_effect=request):
            result = collect_ct("example.org", 2)
        self.assertEqual(result["status"], "collected")
        self.assertTrue(result["fallback_used"])
        self.assertEqual(result["service"], "api.certspotter.com")
        self.assertEqual(result["coverage_window"], "currently_unexpired_certificates_only")
        self.assertEqual(result["matching_names"], [
            "a.example.org", "example.org", "www.example.org"
        ])
        self.assertEqual([name for name, _ in calls],
                         ["crt.sh", "api.certspotter.com"])
        self.assertIn("include_subdomains=true", calls[1][1])
        self.assertNotIn("other.com", json.dumps(result))

    def test_archive_filters_external_and_strips_query(self):
        captures = [
            ["timestamp", "original", "statuscode"],
            ["20260101000000", "https://example.org/?token=SECRET", "200"],
            ["20260102000000", "https://another.org/steal", "200"],
            ["20260103000000", "https://example.org/news?account=SECRET", "200"],
            ["20260104000000", "https://example.org/users/alice@example.org/SECRET", "200"]
        ]
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200, "body_truncated": False},
            json.dumps(captures).encode()
        )):
            out = collect_archive("example.org", timeout=2)
        self.assertEqual(out["capture_count"], 3)
        self.assertEqual([r["path_kind"] for r in out["captures"]],
                         ["root", "non_root", "non_root"])
        self.assertNotIn("SECRET", json.dumps(out))
        self.assertNotIn("alice@example.org", json.dumps(out))
        self.assertNotIn("/news", json.dumps(out))

    def test_truncated_or_non_json_public_source_fails_without_faking_evidence(self):
        for meta, body in (
            ({"status": "collected", "http_status_code": 200, "body_truncated": True}, b'[]'),
            ({"status": "collected", "http_status_code": 429, "body_truncated": False}, b'[]'),
            ({"status": "collected", "http_status_code": 200, "body_truncated": False}, b"<html>rate limit</html>"),
        ):
            with self.subTest(meta=meta):
                with patch("r4_public.intelligence._request", return_value=(meta, body)):
                    self.assertEqual(collect_ct("example.org", 2)["status"], "error")

    def test_local_public_indicator_feed_is_exact_and_never_saved_raw(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "feed.txt"
            p.write_text("# public indicators\n"
                         "https://example.org/unsafe?token=SECRET\n"
                         "notexample.org\n"
                         "https://sub.example.org/other\n")
            result = load_local_feed(p, "example.org")
            self.assertEqual(result["exact_hostname_matches"], 1)
            self.assertEqual(result["entries_examined"], 3)
            self.assertNotIn("SECRET", json.dumps(result))
            self.assertIn("feed_sha256", result)

            typed = load_local_feed(p, "example.org", category="phishing")
            self.assertEqual(typed["phishing_matches"], 1)
            self.assertEqual(typed["malware_matches"], 0)
            report = build_report("example.org", ["8.8.8.8"], {
                "reputation_feed": typed
            }, collected_at="2026-12-12T00:00:00Z")
            by = {r["id"]: r for r in report["controls"]}
            self.assertEqual(by["B06"]["evidence_state"], "hint_only")
            self.assertEqual(by["G02"]["evidence_state"], "hint_only")
            self.assertEqual(by["G01"]["evidence_state"], "no_evidence")

            generic = load_local_feed(p, "example.org")
            report = build_report("example.org", ["8.8.8.8"], {
                "reputation_feed": generic
            }, collected_at="2026-12-12T00:00:00Z")
            by = {r["id"]: r for r in report["controls"]}
            self.assertEqual(by["B06"]["evidence_state"], "hint_only")
            self.assertEqual(by["G02"]["evidence_state"], "no_evidence")
            with self.assertRaises(ValueError):
                load_local_feed(p, "example.org", category="unverified-category")

            p.write_text("https://bücher.ch/hello\n")
            internationalized = load_local_feed(p, "xn--bcher-kva.ch")
            self.assertEqual(internationalized["exact_hostname_matches"], 1)

    def test_optional_sources_never_fetch_by_default(self):
        with patch("r4_public.intelligence._request",
                   side_effect=AssertionError("unexpected external network")):
            result = collect_intel("example.org", timeout=2, enabled=False)
        self.assertEqual({x["status"] for x in result.values()}, {"not_attempted"})

    def test_130_projection_links_only_real_source_observations(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "ct": {"status": "collected", "matching_names": ["example.org"]},
            "archive": {"status": "collected", "captures": [{"path": "/", "timestamp": "20260101"}]},
            "reputation_feed": {"status": "collected", "exact_hostname_matches": 0},
            "authorized_probes": {"status": "not_attempted", "by_control": {}}
        }, collected_at="2026-12-12T00:00:00Z")
        by = {r["id"]: r for r in report["controls"]}
        self.assertEqual(by["A05"]["evidence_state"], "hint_only")
        self.assertEqual(by["G05"]["evidence_state"], "hint_only")
        self.assertEqual(by["G06"]["evidence_state"], "hint_only")
        self.assertEqual(by["G01"]["evidence_state"], "no_evidence")
        self.assertEqual(by["G02"]["evidence_state"], "no_evidence")
        self.assertEqual(by["B06"]["evidence_state"], "no_evidence")
        self.assertEqual(by["K01"]["evidence_state"], "no_evidence")


if __name__ == "__main__":
    unittest.main()
