"""Offline source adapter regression; never queries live websites."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from r4_public.external_sources import (
    collect_commoncrawl, collect_public_indexes, collect_urlscan, collect_urlscan_result,
)
from r4_public.public import build_report
from tools.report_r4_github import render_markdown


class IndexedPublicSourcesTests(unittest.TestCase):
    def test_urlscan_search_filters_exact_domain_private_and_sensitive_paths(self):
        items = [
            {
                "page": {
                    "domain": "news.yahoo.co.jp",
                    "url": "https://news.yahoo.co.jp/articles/abc?private=SECRET",
                    "status": "200",
                },
                "task": {
                    "uuid": "01234567-89ab-cdef-0123-456789abcdef",
                    "visibility": "public",
                    "time": "2026-12-12T12:01:00.000Z",
                },
            },
            {
                "page": {"domain": "sub.news.yahoo.co.jp",
                         "url": "https://sub.news.yahoo.co.jp/"},
                "task": {"uuid": "01234567-89ab-cdef-0123-456789abcdef"},
            },
            {
                "page": {"domain": "news.yahoo.co.jp",
                         "url": "https://news.yahoo.co.jp/"},
                "task": {"uuid": "01234567-89ab-cdef-0123-456789abcdef",
                         "visibility": "unlisted"},
            },
            {
                "page": {"domain": "news.yahoo.co.jp",
                         "url": "https://news.yahoo.co.jp/"},
                "task": {"uuid": "malformed_uuid"},
            },
        ]
        payload = {"results": items, "total": 8, "search_date_limit_days": 365}
        with patch("r4_public.intelligence._json_from_response", return_value=(
            payload, {"status": "collected"},
        )) as request:
            result = collect_urlscan("news.yahoo.co.jp", 4)
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["result_count"], 1)
        self.assertEqual(result["search_date_limit_days"], 365)
        self.assertEqual(result["results"][0]["page_kind"], "news_article_path")
        self.assertEqual(
            result["results"][0]["public_result_url"],
            "https://urlscan.io/result/01234567-89ab-cdef-0123-456789abcdef/",
        )
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertNotIn("sub.news.yahoo.co.jp", json.dumps(result))
        self.assertEqual(request.call_args.args[0], "urlscan.io")
        self.assertIn("page.domain.keyword", request.call_args.args[1])
        self.assertNotIn("submit", request.call_args.args[1])

    def test_urlscan_result_reuses_wappalyzer_and_external_link_domains(self):
        uuid = "01234567-89ab-cdef-0123-456789abcdef"
        scan = {
            "task": {
                "uuid": uuid, "visibility": "public",
                "time": "2026-12-09T07:38:08Z",
                "url": "https://news.yahoo.co.jp/?token=DO_NOT_KEEP",
            },
            "page": {"domain": "news.yahoo.co.jp"},
            "meta": {"processors": {"wappa": {"data": [
                {"app": "React"}, {"app": "Akamai"}, {"app": "React"},
                {"app": "bad\x00secret"}
            ]}}},
            "lists": {"linkDomains": [
                "www.lycorp.co.jp", "cdn.example.com", "news.yahoo.co.jp",
                "localhost", "www.lycorp.co.jp"
            ]},
            "data": {"cookies": [{"secret": "DO_NOT_KEEP"}]},
        }
        result_url = "https://urlscan.io/result/" + uuid + "/"
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200,
             "body_truncated": False},
            json.dumps(scan).encode(),
        )) as fetch:
            result = collect_urlscan_result(
                "news.yahoo.co.jp", {"public_result_url": result_url}, 5
            )
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["technologies_detected"], ["Akamai", "React"])
        self.assertEqual(result["external_link_hostnames"],
                         ["cdn.example.com", "www.lycorp.co.jp"])
        self.assertNotIn("DO_NOT_KEEP", json.dumps(result))
        self.assertIn("/api/v1/result/" + uuid + "/", fetch.call_args.args[1])

    def test_untrusted_result_shapes_do_not_crash_reporting(self):
        uuid = "01234567-89ab-cdef-0123-456789abcdef"
        raw = {
            "task": {"uuid": uuid, "visibility": "public"},
            "page": {"domain": "news.yahoo.co.jp"},
            "meta": ["unexpected", "shape"],
            "lists": "not_a_dict",
        }
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200,
             "body_truncated": False}, json.dumps(raw).encode(),
        )):
            result = collect_urlscan_result(
                "news.yahoo.co.jp",
                {"public_result_url": "https://urlscan.io/result/" + uuid + "/"},
                2,
            )
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["technologies_detected"], [])
        self.assertEqual(result["external_link_hostnames"], [])

    def test_urlscan_result_rejects_truncated_and_cross_domain(self):
        uuid = "01234567-89ab-cdef-0123-456789abcdef"
        snapshot = {"public_result_url": "https://urlscan.io/result/" + uuid + "/"}
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200,
             "body_truncated": True}, b"{}",
        )):
            self.assertEqual(
                collect_urlscan_result("example.org", snapshot, 2)["reason"],
                "bounded_result_too_large",
            )
        with patch("r4_public.intelligence._request", return_value=(
            {"status": "collected", "http_status_code": 200},
            json.dumps({"task": {"uuid": uuid}, "page": {"domain": "other.org"}}).encode(),
        )):
            self.assertEqual(
                collect_urlscan_result("example.org", snapshot, 2)["reason"],
                "result_identity_mismatch",
            )

    def test_urlscan_returns_provider_error_not_fake_coverage(self):
        with patch("r4_public.intelligence._json_from_response", return_value=(
            None, {"status": "error", "reason": "http_non_200",
                   "http_status_code": 429},
        )):
            result = collect_urlscan("example.org", 2)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["http_status_code"], 429)
        self.assertEqual(result["results"], [])

    def test_commoncrawl_reads_only_two_index_requests(self):
        calls = []
        catalog = [
            {"id": "CC-MAIN-2026-05", "cdx-api": "https://evil.example/invalid"},
            {"id": "CC-MAIN-2026-47"},
            {"id": "user-controlled-id"},
        ]
        rows = [
            {"url": "https://news.yahoo.co.jp/", "status": "200",
             "timestamp": "20261108000000"},
            {"url": "https://news.yahoo.co.jp/privacy?token=SECRET",
             "status": "200", "timestamp": "20261109000000"},
            {"url": "https://another.example/other", "status": "200",
             "timestamp": "20261110000000"},
        ]
        def fetch(host, path, timeout, size=0):
            calls.append((host, path, size))
            self.assertEqual(host, "index.commoncrawl.org")
            if path == "/collinfo.json":
                body = json.dumps(catalog).encode()
            else:
                self.assertTrue(path.startswith("/CC-MAIN-2026-47-index?"))
                body = "\n".join(json.dumps(r) for r in rows).encode()
            return ({"status": "collected", "http_status_code": 200,
                     "body_truncated": False}, body)
        with patch("r4_public.intelligence._request", side_effect=fetch):
            result = collect_commoncrawl("news.yahoo.co.jp", 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["index"], "CC-MAIN-2026-47")
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["rejected_records"], 1)
        self.assertEqual([r["page_kind"] for r in result["records"]],
                         ["root", "public_policy_or_notice_path"])
        self.assertNotIn("token=SECRET", json.dumps(result))
        self.assertNotIn("evil.example", json.dumps(result))
        self.assertIn("index.commoncrawl.org", result["query_url"])

    def test_cdx_unavailable_and_truncation_are_not_report_failures(self):
        def fetch(host, path, timeout, size=0):
            if path == "/collinfo.json":
                return (
                    {"status": "collected", "http_status_code": 200},
                    b'[{"id": "CC-MAIN-2026-47"}]',
                )
            return (
                {"status": "collected", "http_status_code": 503,
                 "body_truncated": False},
                b"",
            )
        with patch("r4_public.intelligence._request", side_effect=fetch):
            out = collect_commoncrawl("example.org", 2)
        self.assertEqual(out["status"], "error")
        self.assertEqual(out["http_status_code"], 503)
        self.assertNotIn("record_count", out)

    def test_off_by_default_and_provider_failure_is_isolated(self):
        with patch("r4_public.external_sources.collect_urlscan",
                   side_effect=AssertionError("unexpected request")), \
             patch("r4_public.external_sources.collect_commoncrawl",
                   side_effect=AssertionError("unexpected request")):
            off = collect_public_indexes("example.org", 2)
        self.assertEqual(off["status"], "not_attempted")
        with patch("r4_public.external_sources.collect_urlscan",
                   return_value={"status": "error", "reason": "rate_limited"}), \
             patch("r4_public.external_sources.collect_commoncrawl",
                   return_value={"status": "collected", "record_count": 2}):
            result = collect_public_indexes("example.org", 2, enabled=True)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["urlscan"]["reason"], "rate_limited")
        self.assertEqual(result["commoncrawl"]["record_count"], 2)

    def test_historical_results_never_promote_live_control_evidence(self):
        indexed = {
            "status": "collected",
            "urlscan": {
                "status": "collected", "result_count": 1,
                "results": [{
                    "public_result_url":
                    "https://urlscan.io/result/01234567-89ab-cdef-0123-456789abcdef/"
                }]
            },
            "commoncrawl": {"status": "collected", "record_count": 2},
        }
        report = build_report(
            "news.yahoo.co.jp", ["8.8.8.8"], {"public_indexes": indexed},
            collected_at="2026-12-12T12:00:00Z"
        )
        self.assertEqual(report["summary"]["external_acceptance"]["with_public_evidence"], 0)
        self.assertEqual(report["summary"]["external_acceptance"]["without_public_evidence"], 87)
        self.assertEqual(report["summary"]["security_verdicts"], "not_computed")
        text = render_markdown(report)
        self.assertIn("urlscan.io | collected | 1", text)
        self.assertIn("Common Crawl | collected | 2", text)
        self.assertIn("historical", text.lower())


if __name__ == "__main__":
    unittest.main()
