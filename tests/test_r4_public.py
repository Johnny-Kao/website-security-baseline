"""R4 Public Mode unit tests. All observations are synthetic; zero network calls."""

from __future__ import annotations

import json
import socket
import unittest
from unittest.mock import patch

from r4_public import build_report, load_mapping, normalize_target
from r4_public.mapping import project_controls
from r4_public.public import (
    PublicTargetError, ResourceParser, _cookies_from_headers,
    _safe_headers, _security_txt, collect_public, resolve_public_ips,
)


class PublicModeTests(unittest.TestCase):
    def test_mapping_complete_and_no_internal_collector(self):
        data = load_mapping()
        self.assertEqual(len(data), 130)
        self.assertEqual(len({c["id"] for c in data}), 130)
        self.assertEqual({c["public_coverage"] for c in data},
                         {"observable", "indicator", "not_covered_v0_1"})
        self.assertEqual(len([c for c in data if c["public_coverage"] == "not_covered_v0_1"]), 96)
        self.assertEqual({x for r in data for x in r["sources"]},
                         {"dns", "http", "http_redirect", "tls", "html", "security_txt"})
        self.assertEqual({r["external_assessment_mode"] for r in data},
                         {"public_passive", "authorized_probe", "authenticated_blackbox",
                          "external_clue", "owner_required"})
        self.assertEqual(next(r for r in data if r["id"] == "B02")["external_assessment_mode"],
                         "public_passive")
        self.assertEqual(next(r for r in data if r["id"] == "I03")["external_assessment_mode"],
                         "owner_required")
        self.assertEqual(next(r for r in data if r["id"] == "K01")["external_assessment_mode"],
                         "authorized_probe")
        self.assertEqual(next(r for r in data if r["id"] == "J02")["external_assessment_mode"],
                         "authenticated_blackbox")

    def test_rejects_unscoped_host_paths_ports_or_local_targets(self):
        rejected = [
            "localhost", "localhost.local", "127.0.0.1", "example.test",
            "http://example.org", "https://example.org/private",
            "https://example.org/?token=secret", "https://u:p@example.org/",
            "https://example.org:8443", "example.org:80", "example.org/foo",
            "https://example.org:bad", "metadata.google.internal",
            "example.org#fragment",
        ]
        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises((PublicTargetError, ValueError)):
                    normalize_target(value)
        self.assertEqual(normalize_target("HTTPS://EXAMPLE.org/"), "example.org")
        self.assertEqual(normalize_target("sub.example.org."), "sub.example.org")

    def test_resolver_rejects_any_private_ip_even_when_public_exists(self):
        def dns_result(ips):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

        with patch("r4_public.public.socket.getaddrinfo", return_value=dns_result(["8.8.8.8"])):
            self.assertEqual(resolve_public_ips("example.org"), ["8.8.8.8"])
        for ips in (["8.8.8.8", "127.0.0.1"], ["192.168.1.1"],
                    ["169.254.169.254"], ["203.0.113.2"], ["::1"]):
            with self.subTest(ips=ips):
                with patch("r4_public.public.socket.getaddrinfo", return_value=dns_result(ips)):
                    with self.assertRaises(PublicTargetError):
                        resolve_public_ips("example.org")

    def test_cookie_values_and_query_parameters_never_in_output(self):
        headers = [
            ("Set-Cookie", "__Host-session=TOPSECRET; Secure; HttpOnly; Path=/; SameSite=Lax"),
            ("Location", "https://example.org/login?access_token=TOPSECRET#fragment"),
            ("Content-Security-Policy", "script-src 'nonce-TOPSECRET' https://cdn.example.org/p?token=TOPSECRET"),
        ]
        cookie = _cookies_from_headers(headers)
        visible = _safe_headers(headers, "example.org")
        combined = json.dumps([cookie, visible])
        self.assertNotIn("TOPSECRET", combined)
        self.assertNotIn("access_token", combined)
        self.assertEqual(cookie[0]["name"], "__Host-session")
        self.assertEqual(cookie[0]["value"], "[REDACTED]")
        self.assertEqual(visible["location"], "https://example.org/login")
        self.assertEqual(_safe_headers([("Location", "/go?secret=TOPSECRET")],
                                       "example.org", "http")["location"],
                         "http://example.org/go")
        self.assertIn("nonce-[REDACTED]", visible["content-security-policy"])
        self.assertIsNone(visible["strict-transport-security"])

    def test_html_link_extraction_never_fetches_or_exposes_query(self):
        parser = ResourceParser("example.org")
        parser.feed(
            '<script src="https://cdn.example.org/app.js?secret=ABC123" integrity="sha384-x"></script>'
            '<link rel="stylesheet" href="/style.css?v=secret123">'
            '<iframe src="http://outside.org/embed?token=ABC123"></iframe>'
            '<a href="javascript:alert(1)">bad</a>'
            '<a href="https://external.org/redirect?token=ABC123">link</a>'
            '<form action="/submit?csrf=ABC123" method="post"></form>'
        )
        data = parser.facts()
        result = json.dumps(data)
        self.assertNotIn("ABC123", result)
        self.assertNotIn("secret123", result)
        self.assertNotIn("javascript:", result)
        self.assertTrue(data["resources"]["scripts"][0]["integrity_present"])
        self.assertIn("http://outside.org/embed", data["referenced_http_urls"])
        self.assertTrue(data["links_are_not_fetched"])

    def test_130_control_observation_projection_has_no_security_verdict(self):
        obs = {
            "http": {"status": "collected", "response_headers": {}},
            "tls": {"status": "collected"},
            "dns": {"status": "partial", "records": {}},
            "html": {"status": "collected"},
            "security_txt": {"status": "collected"},
            "http_redirect": {"status": "not_attempted"},
        }
        data = build_report("example.org", ["8.8.8.8"], obs, collected_at="2026-12-12T00:00:00Z")
        self.assertEqual(data["summary"]["total_controls"], 130)
        self.assertEqual(data["summary"]["security_verdicts"], "not_computed")
        by_id = {r["id"]: r for r in data["controls"]}
        self.assertEqual(by_id["D07"]["collection_status"], "collected")
        self.assertEqual(by_id["B05"]["collection_status"], "not_attempted")
        self.assertEqual(by_id["B01"]["collection_status"], "not_implemented")
        self.assertEqual(by_id["B02"]["collection_status"], "not_implemented")
        self.assertEqual(by_id["A01"]["collection_status"], "partial")
        self.assertEqual(by_id["D02"]["collection_status"], "not_attempted")
        self.assertNotIn("verdict", by_id["D07"])
        self.assertNotIn("finding", by_id["D07"])

    def test_security_txt_only_public_known_fields(self):
        meta = {"status": "collected", "http_status_code": 200,
                "response_headers": {"location": None}}
        result = _security_txt(meta, b"Contact: mailto:security@example.org\n"
                                    b"Policy: https://example.org/p?access=SECRET\n"
                                    b"Something: untrusted data\n", "example.org")
        self.assertTrue(result["found"])
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertNotIn("something", result["fields"])
        self.assertEqual(result["fields"]["contact"], ["mailto:security@example.org"])

    def test_network_collector_is_bounded_no_redirect_follow(self):
        calls = []

        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes):
            calls.append((host, ip, path, secure))
            result = {
                "status": "collected", "http_status_code": 200 if secure else 301,
                "response_headers": {
                    "content-type": "text/html",
                    "location": "https://example.org/" if not secure else None
                },
                "ip_connected": ip, "redirects_followed": False,
            }
            tls = {"status": "collected", "negotiated_protocol": "TLSv1.3"} if secure else None
            return result, tls, b"<html><script src='/main.js'></script></html>" if path == "/" else b""

        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch), \
             patch("r4_public.public._dns_details", return_value={"status": "partial", "records": {}}):
            result = collect_public("example.org", include_http_redirect=True)
        self.assertEqual(calls, [
            ("example.org", "8.8.8.8", "/", True),
            ("example.org", "8.8.8.8", "/.well-known/security.txt", True),
            ("example.org", "8.8.8.8", "/", False),
        ])
        self.assertEqual(result["collectors"]["http_redirect"]["http_status_code"], 301)
        self.assertEqual(result["collectors"]["html"]["status"], "collected")
        self.assertEqual(len(result["controls"]), 130)


if __name__ == "__main__":
    unittest.main()
