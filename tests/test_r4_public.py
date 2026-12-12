"""R4 Public Mode tests: fixtures/mocks only, never a network target."""
from __future__ import annotations

import json
import socket
import unittest
from unittest.mock import patch

from r4_public import build_report, load_mapping, normalize_target
from r4_public.public import (PublicTargetError, ResourceParser, _cookies_from_headers,
    _public_hints, _rdap_details, _safe_headers, _safe_url, _same_registrable_domain, _security_txt, _sitemap, collect_public,
    resolve_public_ips)


class PublicModeTests(unittest.TestCase):
    def test_mapping_complete_with_all_required_evidence_states(self):
        rows = load_mapping()
        self.assertEqual(len(rows), len({row["id"] for row in rows}), 130)
        self.assertIn("rdap", {source for row in rows for source in row["sources"]})
        self.assertEqual(next(row for row in rows if row["id"] == "B02")["sources"], ["rdap"])
        self.assertIn("planned_method", rows[0])
        report = build_report("example.org", ["8.8.8.8"], {
            "dns": {"status": "collected", "records": {}}, "rdap": {"status": "collected", "events": [{"action": "expiration", "date": "2030"}]},
            "tls": {"status": "collected"}, "http": {"status": "collected", "http_status_code": 200, "response_headers": {"strict-transport-security": None}},
            "html": {"status": "collected", "resources": {}}, "security_txt": {"status": "collected"},
            "robots_txt": {"status": "collected"}, "sitemap": {"status": "collected"},
            "legal_pages": {"status": "collected"}, "crawl": {"status": "not_attempted"},
            "artifacts": {"status": "not_attempted"}, "http_redirect": {"status": "not_attempted"},
        }, collected_at="2026-12-12T00:00:00Z")
        states = {row["evidence_state"] for row in report["controls"]}
        self.assertTrue({"observed", "hint_only", "no_evidence", "requires_auth", "requires_owner"} <= states)
        b02 = next(row for row in report["controls"] if row["id"] == "B02")
        self.assertEqual(b02["evidence_state"], "hint_only")
        self.assertEqual(b02["evidence_refs"], ["/collectors/rdap/events"])
        self.assertEqual(next(row for row in report["controls"] if row["id"] == "I01")["evidence_state"], "requires_auth")
        self.assertTrue(all("verdict" not in row and "finding" not in row for row in report["controls"]))

    def test_rejects_unsafe_targets_but_accepts_public_page_urls(self):
        for value in ("localhost", "localhost.local", "127.0.0.1", "example.test",
                      "ftp://example.org", "https://u:p@example.org/",
                      "https://example.org:8443", "example.org:80", "example.org/foo",
                      "metadata.google.internal"):
            with self.subTest(value=value):
                with self.assertRaises((PublicTargetError, ValueError)):
                    normalize_target(value)
        for url in ("HTTPS://EXAMPLE.org/", "http://example.org",
                    "https://example.org/private", "https://example.org/?token=secret"):
            with self.subTest(url=url):
                self.assertEqual(normalize_target(url), "example.org")

    def test_resolver_rejects_any_private_ip_even_when_public_exists(self):
        def answer(ips): return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]
        with patch("r4_public.public.socket.getaddrinfo", return_value=answer(["8.8.8.8"])):
            self.assertEqual(resolve_public_ips("example.org"), ["8.8.8.8"])
        for ips in (["8.8.8.8", "127.0.0.1"], ["192.168.1.1"], ["169.254.169.254"], ["203.0.113.2"], ["::1"]):
            with self.subTest(ips=ips):
                with patch("r4_public.public.socket.getaddrinfo", return_value=answer(ips)):
                    with self.assertRaises(PublicTargetError): resolve_public_ips("example.org")

    def test_cookie_values_csp_nonces_and_query_parameters_are_redacted(self):
        headers = [("Set-Cookie", "__Host-session=TOPSECRET; Secure; HttpOnly; Path=/; SameSite=Lax"),
                   ("Location", "https://example.org/login?access_token=TOPSECRET#fragment"),
                   ("Content-Security-Policy", "script-src 'nonce-TOPSECRET' https://cdn.example.org/p?token=TOPSECRET")]
        serialized = json.dumps([_cookies_from_headers(headers), _safe_headers(headers, "example.org")])
        self.assertNotIn("TOPSECRET", serialized); self.assertNotIn("access_token", serialized)
        self.assertIn("nonce-[REDACTED]", serialized)

    def test_html_sitemap_and_static_candidates_are_inventory_only(self):
        parser = ResourceParser("example.org")
        parser.feed('<script src="/app.js?secret=ABC" integrity="x"></script><a href="/privacy?x=1">Privacy policy</a><a href="https://evil.example/x">outside</a><form action="/submit" method="post">')
        data = parser.facts()
        self.assertNotIn("ABC", json.dumps(data)); self.assertTrue(data["resources"]["scripts"][0]["integrity_present"])
        sitemap = _sitemap({"status": "collected", "http_status_code": 200}, b"<loc>https://example.org/about?token=x</loc><loc>https://evil.example/a</loc>", "example.org")
        self.assertEqual(sitemap["same_host_urls"], ["/about"])

    def test_security_txt_and_rdap_store_only_selected_public_fields(self):
        result = _security_txt({"status": "collected", "http_status_code": 200, "response_headers": {}}, b"Contact: mailto:security@example.org\nPolicy: https://example.org/p?access=SECRET\nX: discard", "example.org")
        self.assertTrue(result["found"]); self.assertNotIn("SECRET", json.dumps(result)); self.assertNotIn("x", result["fields"])
        rdap = {"ldhName": "example.com", "status": ["active"], "events": [{"eventAction": "expiration", "eventDate": "2030-01-01"}], "entities": [{"roles": ["registrar"], "handle": "REG-1"}]}
        fake_meta = {"status": "collected", "http_status_code": 200, "response_headers": {}}
        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), patch("r4_public.public._fetch", return_value=(fake_meta, None, json.dumps(rdap).encode())) as fetch:
            observed = _rdap_details("example.com", 1)
        self.assertEqual(observed["events"][0]["action"], "expiration")
        self.assertEqual(fetch.call_args.args[0], "rdap.verisign.com")
        self.assertEqual(observed["raw_response_stored"], False)

    def test_rdap_non_200_truncated_and_invalid_json_are_not_collected(self):
        for code, body, truncated in ((404, b'{}', False), (200, b'{}', True),
                                      (200, b'[]', False)):
            with self.subTest(code=code, body=body):
                meta = {"status": "collected", "http_status_code": code,
                        "body_truncated": truncated}
                with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
                     patch("r4_public.public._fetch", return_value=(meta, None, body)):
                    result = _rdap_details("example.com", 1)
                self.assertEqual(result["status"], "error")

    def test_cross_site_redirect_is_not_trusted_as_same_registrable(self):
        self.assertTrue(_same_registrable_domain("example.co.uk", "www.example.co.uk"))
        self.assertFalse(_same_registrable_domain("a.co.uk", "b.co.uk"))
        self.assertFalse(_same_registrable_domain("example.org", "accounts.example.org"))
        self.assertIsNone(_safe_url("https://\ud800/", "https://example.org/"))

    def test_network_collector_uses_only_fixed_paths_and_opt_ins(self):
        calls = []
        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes, accept=""):
            calls.append((host, path, secure, max_bytes))
            meta = {"status": "collected", "http_status_code": 200 if secure else 301,
                    "response_headers": {"content-type": "text/html", "location": "https://www.example.org/" if not secure else None},
                    "cookie_attributes": [], "bytes_read": 0, "body_truncated": False, "ip_connected": ip}
            body = b'<a href="/about">About</a><script src="/main.js"></script>' if path == "/" and secure else b""
            return meta, ({"status": "collected", "negotiated_protocol": "TLSv1.3"} if secure else None), body
        base_dns = {"status": "collected", "addresses": {}, "records": {}}
        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), patch("r4_public.public._fetch", side_effect=fake_fetch), patch("r4_public.public._dns_details", return_value=base_dns), patch("r4_public.public._rdap_details", return_value={"status": "not_attempted"}):
            report = collect_public("example.org", include_http_redirect=True, crawl_pages=1, collect_static_assets=True)
        self.assertEqual([call[1] for call in calls], ["/", "/.well-known/security.txt", "/robots.txt", "/sitemap.xml", "/", "/about", "/main.js"])
        self.assertTrue(all(host == "example.org" for host, _, _, _ in calls))
        self.assertEqual(report["collectors"]["crawl"]["pages"][0]["path"], "/about")
        self.assertFalse(report["collectors"]["artifacts"]["items"][0]["body_stored"])

    def test_failed_source_never_creates_phantom_evidence(self):
        report = build_report("example.com", ["8.8.8.8"], {"rdap": {"status": "error"}, "http": {"status": "error"}}, collected_at="x")
        b02 = next(row for row in report["controls"] if row["id"] == "B02")
        self.assertEqual(b02["evidence_state"], "no_evidence"); self.assertEqual(b02["evidence_refs"], [])

    def test_empty_rdap_or_cookie_collector_is_not_control_evidence(self):
        report = build_report("example.com", ["8.8.8.8"], {
            "rdap": {"status": "collected", "events": [], "registrar": None},
            "http": {"status": "collected", "cookie_attributes": [], "response_headers": {}},
        }, collected_at="x")
        by_id = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by_id["B02"]["evidence_state"], "no_evidence")
        self.assertEqual(by_id["I07"]["evidence_state"], "no_evidence")

    def test_empty_static_asset_is_not_downloaded_content_evidence(self):
        zero = {
            "status": "collected",
            "items": [{
                "status": "collected", "http_status_code": 200,
                "bytes_read": 0,
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            }]
        }
        report = build_report("example.org", ["8.8.8.8"], {
            "artifacts": zero
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["F08"]["evidence_state"], "no_evidence")
        self.assertEqual(by["F08"]["evidence_refs"], [])

        zero["items"].append({
            "status": "collected", "http_status_code": 200,
            "resource_kind": "scripts", "content_type": "text/javascript",
            "bytes_read": 16, "sha256": "a" * 64
        })
        report = build_report("example.org", ["8.8.8.8"], {
            "artifacts": zero
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["F08"]["evidence_state"], "hint_only")
        self.assertEqual(by["F08"]["evidence_refs"], ["/collectors/artifacts/items"])

        zero["items"][1]["content_type"] = "text/html"
        report = build_report("example.org", ["8.8.8.8"], {
            "artifacts": zero
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["F08"]["evidence_state"], "no_evidence")

    def test_no_phantom_paths_from_source_success_alone(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "http": {"status": "collected", "http_status_code": 200,
                     "response_headers": {"strict-transport-security": None,
                                          "content-security-policy": None}},
            "html": {"status": "collected", "resources": {}},
            "dns": {"status": "partial", "records": {}},
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["D07"]["evidence_refs"],
                         ["/collectors/http/response_headers/strict-transport-security"])
        self.assertEqual(by["E01"]["evidence_state"], "observed")
        self.assertEqual(by["I07"]["evidence_state"], "no_evidence")
        self.assertEqual(by["B05"]["evidence_state"], "no_evidence")
        self.assertEqual(by["F08"]["evidence_state"], "no_evidence")
        self.assertEqual(by["G03"]["evidence_state"], "no_evidence")
        self.assertEqual(by["D03"]["evidence_state"], "no_evidence")

    def test_unstructured_collected_source_not_a_header_observation(self):
        report = build_report("example.org", ["8.8.8.8"], {
            "http": {"status": "collected", "response_headers": {}}
        }, collected_at="2026-12-12T00:00:00Z")
        by = {row["id"]: row for row in report["controls"]}
        self.assertEqual(by["D07"]["evidence_refs"], [])
        self.assertEqual(by["D07"]["evidence_state"], "no_evidence")

    def test_public_fingerprint_and_policy_hints_only_when_observed(self):
        parser = ResourceParser("example.org")
        parser.feed(
            '<meta name="generator" content="WordPress 6.9">'
            '<script src="/wp-content/plugins/sample-plugin/react-18.2.0.min.js" integrity="sha384-x"></script>'
            '<a href="/privacy">Privacy policy</a>'
            '<a href="/subprocessors">Subprocessor list</a>'
            '<a href="https://github.com/owner/project">Source code</a>'
            '<a href="/status">Service status</a>'
            '<a href="/security-advisories">Security advisories</a>'
            '<a href="/audit">Audit report</a>'
        )
        html = {"status": "collected", **parser.facts()}
        dns = {"status": "collected", "records": {
            "NS": {"status": "answered", "values": ["lisa.ns.cloudflare.com"]}
        }}
        http = {"status": "collected", "http_status_code": 200,
                "response_headers": {"server": "nginx/1.24.0", "x-powered-by": "PHP/8.3"}}
        hints = _public_hints(http, html, dns)
        self.assertEqual(hints["edge"]["provider_indicators"], ["cloudflare"])
        self.assertTrue(hints["frontend"]["sri_references"])
        report = build_report("example.org", ["8.8.8.8"], {
            "http": http, "html": html, "dns": dns, "public_hints": hints,
        }, collected_at="2026-12-12T00:00:00Z")
        by = {item["id"]: item for item in report["controls"]}
        for control in ("A03", "C06", "C07", "G08", "H02", "H03", "H04",
                        "M02", "M05", "N01", "N07", "N08", "O03", "P06", "P07", "P09"):
            with self.subTest(control=control):
                self.assertEqual(by[control]["evidence_state"], "hint_only")
                self.assertTrue(by[control]["evidence_refs"])
        self.assertEqual(by["H01"]["evidence_state"], "no_evidence")

        empty = _public_hints({"status": "collected", "response_headers": {}},
                              {"status": "collected", "resources": {}},
                              {"status": "partial", "records": {}})
        report = build_report("example.org", ["8.8.8.8"], {
            "public_hints": empty
        }, collected_at="2026-12-12T00:00:00Z")
        by = {item["id"]: item for item in report["controls"]}
        for control in ("A03", "C06", "H01", "H02", "H03", "H04", "N01", "N07", "P07"):
            self.assertEqual(by[control]["evidence_state"], "no_evidence")


if __name__ == "__main__": unittest.main()
