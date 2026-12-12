"""Offline canonical www/non-www HTTPS evidence tests. No real network traffic."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from r4_public.public import _collect_https_canonical, _safe_headers, collect_public, build_report


def response(host: str, path: str, secure: bool):
    if not secure:
        raise AssertionError("No port-80 test should be sent")
    if host == "example.org":
        if path == "/":
            return (
                {"status": "collected", "http_status_code": 301,
                 "response_headers": {
                     "location": "https://www.example.org/", "content-type": "text/html",
                     "strict-transport-security": "max-age=100"},
                 "cookie_attributes": [], "body_truncated": False},
                {"status": "collected", "negotiated_protocol": "TLSv1.3"},
                b"<html>Moved</html>"
            )
        return ({"status": "collected", "http_status_code": 404,
                 "response_headers": {"content-type": "text/plain"},
                 "cookie_attributes": [], "body_truncated": False}, None, b"")
    if host != "www.example.org":
        raise AssertionError("unexpected host " + host)
    if path == "/":
        return (
            {"status": "collected", "http_status_code": 200,
             "response_headers": {
                 "location": None, "content-type": "text/html",
                 "content-security-policy": "default-src 'self'",
                 "strict-transport-security": None},
             "cookie_attributes": [
                 {"name": "session", "secure": True, "http_only": True,
                  "same_site": "Lax", "value": "[REDACTED]"}],
             "body_truncated": False},
            {"status": "collected", "negotiated_protocol": "TLSv1.3",
             "certificate": {"subject_alt_names": [["DNS", "www.example.org"]],
                             "not_after": "2030-01-01"}},
            b'<html><a href="/about">About</a><script src="/app.js"></script></html>'
        )
    if path == "/.well-known/security.txt":
        return ({"status": "collected", "http_status_code": 200,
                 "response_headers": {"content-type": "text/plain"},
                 "cookie_attributes": [], "body_truncated": False},
                None, b"Contact: mailto:security@example.org\n")
    if path in ("/robots.txt", "/sitemap.xml"):
        return ({"status": "collected", "http_status_code": 200,
                 "response_headers": {"content-type": "text/plain"},
                 "cookie_attributes": [], "body_truncated": False}, None, b"")
    if path == "/about":
        return ({"status": "collected", "http_status_code": 200,
                 "response_headers": {"content-type": "text/html"},
                 "cookie_attributes": [], "body_truncated": False}, None,
                b"<html>About</html>")
    raise AssertionError("Unexpected URL path " + path)


class CanonicalCollectionTests(unittest.TestCase):
    def test_follows_one_www_https_root_and_retains_both_origin_evidence(self):
        calls = []
        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes, accept=""):
            calls.append((host, path, secure))
            return response(host, path, secure)

        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch), \
             patch("r4_public.public._dns_details", return_value={"status": "partial", "records": {}}), \
             patch("r4_public.public._rdap_details", return_value={"status": "not_attempted"}):
            report = collect_public("example.org", follow_https_canonical=True,
                                    crawl_pages=1)
        self.assertEqual(report["collectors"]["http"]["http_status_code"], 301)
        self.assertEqual(report["target"]["hostname"], "example.org")
        self.assertEqual(report["target"]["canonical_observed_hostname"],
                         "www.example.org")
        canon = report["collectors"]["canonical"]
        self.assertEqual(canon["status"], "collected")
        self.assertEqual(canon["hostname"], "www.example.org")
        self.assertEqual(canon["http"]["http_status_code"], 200)
        self.assertEqual(canon["security_txt"]["fields"]["contact"],
                         ["mailto:security@example.org"])
        self.assertEqual(report["collectors"]["crawl"]["hostname"], "www.example.org")
        self.assertEqual(report["collectors"]["crawl"]["pages"][0]["path"], "/about")
        self.assertEqual(report["collectors"]["request_budget"]["requests_used"], 9)
        self.assertEqual(len(calls), 9)
        self.assertTrue(all(host in ("example.org", "www.example.org") for host, _, _ in calls))
        self.assertEqual(len(report["controls"]), 130)
        by = {row["id"]: row for row in report["controls"]}
        self.assertIn("/collectors/canonical/http/response_headers/content-security-policy",
                      by["E01"]["evidence_refs"])
        self.assertIn("/collectors/canonical/http/cookie_attributes",
                      by["I07"]["evidence_refs"])
        self.assertIn("/collectors/canonical/security_txt/fields/contact",
                      by["P08"]["evidence_refs"])
        self.assertIn("/collectors/canonical/html/resources/scripts",
                      by["N04"]["evidence_refs"])
        self.assertNotIn("private_session_value", json.dumps(report["collectors"]).lower())

    def test_default_does_not_follow(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "http": {"status": "collected", "http_status_code": 301},
            "canonical": {"status": "not_attempted"}
        }, collected_at="2026-12-12T00:00:00Z")
        self.assertEqual(next(row for row in report["controls"] if row["id"] == "I07")["evidence_state"],
                         "no_evidence")
        self.assertIsNone(report["target"]["canonical_observed_hostname"])

    def test_external_path_query_or_different_host_blocked_without_network(self):
        for location in (
            "https://notexample.org/", "http://www.example.org/",
            "https://www.example.org/private", "https://www.example.org/?secret=abc",
            "https://user:pass@www.example.org/", "https://www.example.org:8443/",
            "https://foo.example.org/", "/newpath", "javascript:alert(1)"
        ):
            with self.subTest(location=location), \
                 patch("r4_public.public.resolve_public_ips", side_effect=AssertionError("DNS must not resolve")), \
                 patch("r4_public.public._fetch", side_effect=AssertionError("fetch blocked")):
                result = _collect_https_canonical(
                    "example.org",
                    {"status": "collected", "http_status_code": 301,
                     "response_headers": {"location": location}}, timeout=1
                )
                self.assertEqual(result["status"], "not_attempted")
                self.assertEqual(result["requests_used"], 0)

    def test_redacted_location_query_does_not_become_followable_root(self):
        headers = _safe_headers([
            ("Location", "https://www.example.org/?access_token=PRIVATE")
        ], "example.org")
        self.assertEqual(headers["location"], "https://www.example.org/")
        self.assertTrue(headers["location_had_query_or_fragment"])
        with patch("r4_public.public.resolve_public_ips",
                   side_effect=AssertionError("no request permitted")), \
             patch("r4_public.public._fetch",
                   side_effect=AssertionError("no fetch permitted")):
            state = _collect_https_canonical("example.org", {
                "status": "collected", "http_status_code": 301,
                "response_headers": headers,
            }, timeout=1)
        self.assertEqual(state["status"], "not_attempted")
        self.assertEqual(state["requests_used"], 0)

    def test_port_80_redirect_preserves_redaction_flag_without_following(self):
        calls = []
        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes, accept=""):
            calls.append((host, path, secure))
            if not secure:
                headers = _safe_headers([
                    ("Location", "https://www.example.org/?token=PRIVATE")
                ], "example.org", "http")
                return ({"status": "collected", "http_status_code": 301,
                         "response_headers": headers}, None, b"")
            return response(host, path, True)

        with patch("r4_public.public.resolve_public_ips",
                   return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch), \
             patch("r4_public.public._dns_details",
                   return_value={"status": "partial", "records": {}}), \
             patch("r4_public.public._rdap_details",
                   return_value={"status": "not_attempted"}):
            report = collect_public(
                "example.org", include_http_redirect=True,
                allow_same_registrable_redirect=True
            )
        self.assertEqual(len(calls), 5)
        self.assertTrue(all(host == "example.org" for host, _, _ in calls))
        redirect = report["collectors"]["http_redirect"]
        self.assertTrue(redirect["location_had_query_or_fragment"])
        self.assertEqual(redirect["location"], "https://www.example.org/")
        self.assertNotIn("same_registrable_redirect_observation", redirect)
        d02 = next(row for row in report["controls"] if row["id"] == "D02")
        self.assertIn("/collectors/http_redirect/location_had_query_or_fragment",
                      d02["evidence_refs"])

    def test_rejects_rebind_even_with_www_redirect(self):
        with patch("r4_public.public.resolve_public_ips",
                   side_effect=ValueError("Private IP rejected")), \
             patch("r4_public.public._fetch",
                   side_effect=AssertionError("cannot connect")):
            # The public API only catches PublicTargetError; malformed test inputs
            # should not silently appear as successful evidence.
            with self.assertRaises(ValueError):
                _collect_https_canonical("example.org", {
                    "status": "collected", "http_status_code": 301,
                    "response_headers": {"location": "https://www.example.org/"}
                }, timeout=1)


if __name__ == "__main__":
    unittest.main()
