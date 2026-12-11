"""IANA RFC 9224 RDAP bootstrap — deterministic and SSRF-negative tests."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from r4_public.public import _rdap_details, _rdap_service, _select_iana_rdap_service


class IanaRDAPTests(unittest.TestCase):
    def test_longest_suffix_match_and_public_https_service_validation(self):
        registry = {"services": [
            [["uk"], ["https://rdap.uk/"]],
            [["co.uk"], ["https://rdap.registry.co.uk/rdap/"]],
            [["ch"], ["http://rdap.example.ch/"]],
            [["jp"], ["https://localhost.local/rdap/", "https://127.0.0.1/private",
                      "https://rdap.jp:8888/", "https://user:pass@rdap.jp/",
                      "https://rdap.jp/../../private", "https://rdap.jp/rdap/"]]
        ]}
        self.assertEqual(_select_iana_rdap_service("example.co.uk", registry),
                         ("rdap.registry.co.uk", "/rdap/domain/{}"))
        self.assertEqual(_select_iana_rdap_service("example.jp", registry),
                         ("rdap.jp", "/rdap/domain/{}"))
        self.assertIsNone(_select_iana_rdap_service("example.ch", registry))
        self.assertIsNone(_select_iana_rdap_service("example.invalid", registry))

    def test_iana_bootstrap_and_registry_fetch_are_ip_pinned(self):
        bootstrap = {"services": [[["ch"], ["https://rdap.nic.ch/rdap/"]]]}
        rdap = {
            "ldhName": "example.ch",
            "events": [{"eventAction": "expiration", "eventDate": "2031-05-05T00:00:00Z"}],
            "status": ["active"],
        }
        calls = []

        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes, accept):
            calls.append((host, ip, path, secure))
            body = json.dumps(bootstrap if host == "data.iana.org" else rdap).encode()
            return {"status": "collected", "http_status_code": 200,
                    "body_truncated": False}, None, body

        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch):
            result = _rdap_details("example.ch", timeout=2)
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["bootstrap_source"], "iana_rfc9224")
        self.assertEqual(result["events"][0]["action"], "expiration")
        self.assertEqual(calls, [
            ("data.iana.org", "8.8.8.8", "/rdap/dns.json", True),
            ("rdap.nic.ch", "8.8.8.8", "/rdap/domain/example.ch", True),
        ])

    def test_unsafe_iana_service_not_fetched(self):
        bootstrap = {"services": [[["ch"], ["https://169.254.169.254/secret",
                                             "http://some-public-host.ch/",
                                             "https://rdap.example.ch/?token=1"]]]}
        def fake_fetch(host, ip, path, *, secure, timeout, max_bytes, accept):
            self.assertEqual(host, "data.iana.org")
            return {"status": "collected", "http_status_code": 200,
                    "body_truncated": False}, None, json.dumps(bootstrap).encode()

        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch", side_effect=fake_fetch) as fetch:
            result = _rdap_service("example.ch", timeout=2)
        self.assertEqual(result["status"], "not_attempted")
        self.assertEqual(fetch.call_count, 1)

    def test_truncated_iana_registry_never_produces_evidence(self):
        with patch("r4_public.public.resolve_public_ips", return_value=["8.8.8.8"]), \
             patch("r4_public.public._fetch",
                   return_value=({"status": "collected", "http_status_code": 200,
                                  "body_truncated": True}, None, b'{}')):
            result = _rdap_service("example.jp", timeout=2)
        self.assertEqual(result["status"], "error")


if __name__ == "__main__":
    unittest.main()
