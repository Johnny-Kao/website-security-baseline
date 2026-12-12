"""R4 origin-report compatibility tests for diverse public website conditions.

All network interactions are mocked and deterministic. Nothing contacts a
third-party website, and no active vulnerability testing is performed.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from r4_public.public import (
    PublicTargetError, build_report, collect_public, normalize_target,
)


class WebsiteInputCompatibilityTests(unittest.TestCase):
    def test_accepts_pasted_http_and_https_page_urls_at_origin_only(self):
        cases = {
            "example.org": "example.org",
            "HTTPS://EXAMPLE.org/a?token=SECRET#fragment": "example.org",
            "http://www.example.org/en/products?id=8": "www.example.org",
            "https://bücher.ch/news?secret=value": "xn--bcher-kva.ch",
            "https://example.org:443/secure": "example.org",
            "http://example.org:80/page": "example.org",
        }
        for item, expected in cases.items():
            with self.subTest(item=item):
                self.assertEqual(normalize_target(item), expected)

    def test_rejects_unsafe_or_unsupported_target_inputs(self):
        for item in (
            "ftp://example.org/a", "https://user:secret@example.org",
            "https://example.org:8080/a", "http://example.org:8443/x",
            "https://127.0.0.1/", "https://localhost.local/",
            "https://example.test/", "example.org/admin",
        ):
            with self.subTest(item=item):
                with self.assertRaises((PublicTargetError, ValueError)):
                    normalize_target(item)

    def test_unresolvable_public_domain_gets_complete_factual_report(self):
        for message in ("Cannot resolve target: gaierror", "No DNS addresses returned"):
            with self.subTest(message=message), \
                 patch("r4_public.public.resolve_public_ips",
                       side_effect=PublicTargetError(message)), \
                 patch("r4_public.public._fetch",
                       side_effect=AssertionError("no network after DNS failure")):
                report = collect_public("https://example.org/deep?q=secret",
                                        follow_https_canonical=True,
                                        public_intel=True)
            self.assertEqual(report["target"]["hostname"], "example.org")
            self.assertEqual(report["target"]["resolved_public_addresses"], [])
            self.assertEqual(report["collection_outcome"]["state"], "dns_unavailable")
            self.assertEqual(report["collectors"]["request_budget"]["requests_used"], 0)
            self.assertEqual(report["summary"]["total_controls"], 130)
            self.assertEqual(report["summary"]["external_acceptance"]["denominator"], 87)
            self.assertEqual(report["summary"]["external_acceptance"]["with_public_evidence"], 0)
            self.assertEqual(report["summary"]["external_acceptance"]["without_public_evidence"], 87)
            self.assertEqual(report["summary"]["security_verdicts"], "not_computed")
            self.assertNotIn("q=secret", str(report))

    def test_news_like_crawl_skips_account_and_purchase_paths(self):
        from r4_public.public import _crawl
        links = (
            "/users/me", "/purchase/subscription", "/settings/blocked-users",
            "/users/settings", "/flash", "/live", "/categories/world"
        )
        root = {
            "status": "collected",
            "resources": {
                "links": [
                    {"url": "https://news.yahoo.co.jp" + path, "text": path}
                    for path in links
                ]
            },
        }
        requested = []

        def fake_fetch(host, address, path, *, secure, timeout, max_bytes):
            requested.append(path)
            self.assertEqual(host, "news.yahoo.co.jp")
            self.assertTrue(secure)
            return (
                {"status": "collected", "http_status_code": 200,
                 "response_headers": {"content-type": "text/html"},
                 "bytes_read": 15, "body_truncated": False},
                None, b"<html></html>",
            )

        with patch("r4_public.public._fetch", side_effect=fake_fetch):
            result = _crawl(
                "news.yahoo.co.jp", "8.8.8.8", root,
                {"same_host_urls": ["/purchase/subscription", "/flash"]},
                pages=2, timeout=2, request_budget=2
            )
        self.assertEqual(result["status"], "collected")
        self.assertEqual(requested, ["/flash", "/live"])
        self.assertEqual([row["path"] for row in result["pages"]],
                         ["/flash", "/live"])

    def test_news_footer_governance_links_survive_eighty_link_cap(self):
        from r4_public.public import ResourceParser, _legal_pages, _public_hints
        html = "<html>" + "".join(
            f'<a href="/articles/{number:040d}">新聞 {number}</a>'
            for number in range(110)
        )
        html += '<a href="https://www.lycorp.co.jp/ja/company/privacypolicy/">プライバシーポリシー</a>'
        html += '<a href="https://www.lycorp.co.jp/ja/company/procurement-purchasing/">委託先管理</a>'
        html += '<a href="https://www.lycorp.co.jp/ja/privacy-security/announcement/">セキュリティのお知らせ</a>'
        html += '<a href="https://www.lycorp.co.jp/ja/privacy-security/security/external-certification/">外部認証</a>'
        html += "</html>"
        parser = ResourceParser("news.yahoo.co.jp")
        parser.feed(html)
        facts = parser.facts()
        links = facts["resources"]["links"]
        self.assertEqual(len(links), 80)
        urls = {row["url"] for row in links}
        self.assertIn("https://www.lycorp.co.jp/ja/company/privacypolicy/", urls)
        self.assertIn("https://www.lycorp.co.jp/ja/company/procurement-purchasing/", urls)
        self.assertIn("https://www.lycorp.co.jp/ja/privacy-security/announcement/", urls)
        self.assertIn("https://www.lycorp.co.jp/ja/privacy-security/security/external-certification/", urls)
        self.assertNotIn("https://news.yahoo.co.jp/articles/" + f"{79:040d}", urls)
        hints = _public_hints({"status": "not_attempted"}, {"status": "collected", **facts}, {})
        self.assertIn("https://www.lycorp.co.jp/ja/company/procurement-purchasing/",
                      hints["links"]["supplier"])
        self.assertIn("https://www.lycorp.co.jp/ja/privacy-security/announcement/",
                      hints["links"]["advisories"])
        self.assertIn("https://www.lycorp.co.jp/ja/privacy-security/security/external-certification/",
                      hints["links"]["audits"])
        self.assertTrue(_legal_pages({"status": "collected", **facts})["candidates"])

    def test_public_asset_version_keeps_complete_number(self):
        from r4_public.public import _public_hints
        html = {
            "status": "collected",
            "resources": {
                "links": [],
                "scripts": [
                    {"url": "https://s.yimg.jp/images/ds/cl/ds-custom-logger-1.3.0.min.js"},
                    {"url": "https://s.yimg.jp/images/ds/yas/ual-4.3.0.min.js"},
                ],
                "stylesheets": [],
            },
        }
        versions = _public_hints({"status": "not_attempted"}, html, {})[
            "technology"]["library_filename_versions"]
        self.assertEqual([item["filename_version_hint"] for item in versions],
                         ["1.3.0", "4.3.0"])

    def test_robots_declared_sitemaps_are_fetched_only_with_bounded_provenance(self):
        from r4_public.public import _discover_robots_sitemaps
        requested = []
        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes):
            requested.append(path)
            self.assertEqual(host, "news.yahoo.co.jp")
            self.assertTrue(secure)
            if path == "/sitemaps.xml":
                body = (b'<sitemapindex><sitemap><loc>'
                        b'https://news.yahoo.co.jp/sitemaps/article.xml'
                        b'</loc></sitemap></sitemapindex>')
            elif path == "/sitemaps/article.xml":
                body = (b'<urlset><url><loc>https://news.yahoo.co.jp/articles/abc123'
                        b'</loc></url></urlset>')
            else:
                raise AssertionError("Unexpected path")
            return (
                {"status": "collected", "http_status_code": 200,
                 "body_truncated": False}, None, body,
            )
        robots = {
            "status": "collected",
            "same_host_sitemaps": ["/sitemaps.xml", "/sitemaps/article.xml"]
        }
        missing_root = {"status": "collected", "http_status_code": 404,
                        "url_count": 0, "same_host_urls": []}
        with patch("r4_public.public._fetch", side_effect=fake_fetch):
            found = _discover_robots_sitemaps(
                "news.yahoo.co.jp", "8.8.8.8", robots, missing_root,
                timeout=2, request_budget=2,
            )
        self.assertEqual(requested, ["/sitemaps.xml", "/sitemaps/article.xml"])
        self.assertEqual(found["requests_used"], 2)
        self.assertEqual(found["same_host_urls"], ["/articles/abc123"])
        self.assertEqual(found["observations"][0]["document_kind"], "sitemap_index")
        self.assertEqual(found["observations"][1]["document_kind"], "urlset")
        with patch("r4_public.public._fetch", side_effect=AssertionError("no requests")):
            skipped = _discover_robots_sitemaps(
                "news.yahoo.co.jp", "8.8.8.8", robots, missing_root,
                timeout=2, request_budget=0,
            )
        self.assertEqual(skipped["requests_used"], 0)

    def test_private_dns_answer_still_blocked_not_downgraded(self):
        with patch("r4_public.public.resolve_public_ips",
                   side_effect=PublicTargetError(
                       "Refusing DNS target with private, loopback or reserved address")), \
             patch("r4_public.public._fetch",
                   side_effect=AssertionError("private address must never be contacted")):
            with self.assertRaises(PublicTargetError):
                collect_public("example.org")

    def test_http_only_site_is_reported_despite_https_errors(self):
        calls = []
        def fake_fetch(host, address, path, *, secure, timeout, max_bytes, accept=""):
            calls.append((secure, path))
            if secure:
                return ({"status": "error", "error_class": "SSLError"}, None, b"")
            return (
                {"status": "collected", "http_status_code": 200,
                 "response_headers": {"location": None},
                 "cookie_attributes": [], "bytes_read": 0},
                None, b"",
            )
        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch), \
             patch("r4_public.public._dns_details",
                   return_value={"status": "partial", "addresses": {"A": ["8.8.8.8"], "AAAA": []},
                                 "records": {}}), \
             patch("r4_public.public._rdap_details",
                   return_value={"status": "not_attempted"}):
            report = collect_public("http://example.org/welcome", include_http_redirect=True)
        self.assertEqual(report["collection_outcome"]["state"],
                         "http_response_observed_https_unavailable")
        self.assertEqual(report["collection_outcome"]["plain_http_status_code"], 200)
        self.assertEqual(report["collectors"]["http"]["status"], "error")
        self.assertEqual(report["collectors"]["request_budget"]["requests_used"], 5)
        self.assertEqual(len(calls), 5)
        self.assertEqual(len(report["controls"]), 130)

    def test_http_403_404_are_factual_responses_not_scanner_failures(self):
        for response_code in (403, 404, 429, 503):
            report = build_report("example.org", ["8.8.8.8"], {
                "http": {"status": "collected", "http_status_code": response_code,
                         "response_headers": {"strict-transport-security": None}},
                "tls": {"status": "collected"},
            }, collected_at="2026-12-12T00:00:00Z")
            with self.subTest(response_code=response_code):
                self.assertEqual(report["collection_outcome"]["state"],
                                 "https_response_observed")
                self.assertEqual(report["collection_outcome"]["https_http_status_code"],
                                 response_code)
                self.assertEqual(report["summary"]["total_controls"], 130)
                self.assertEqual(report["summary"]["security_verdicts"], "not_computed")


if __name__ == "__main__":
    unittest.main()
