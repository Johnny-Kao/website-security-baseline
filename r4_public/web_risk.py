"""Read-only Google Web Risk reputation lookup; never starts a site scan."""
import json
import re
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
PROVIDER = "https://docs.cloud.google.com/web-risk/docs/lookup-api"
API = "https://webrisk.googleapis.com/v1/uris:search"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch(url, timeout):
    with build_opener(NoRedirect()).open(Request(url, headers={"Accept": "application/json"}), timeout=timeout) as response:
        data = response.read(65537)
        if len(data) > 65536:
            raise ValueError("oversize response")
        return json.loads(data)


def lookup(origin, api_key, *, timeout=5, fetch=_fetch):
    """One HTTPS origin reputation query; never returns credentials or raw response."""
    parsed = urlsplit(origin)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or parsed.netloc != host or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host)
            or "." not in host or len(host) > 253
            or not host.rsplit(".", 1)[-1].isalpha()
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("expected a plain HTTPS public hostname origin")
    base = {"source": "Google Web Risk", "source_url": PROVIDER,
            "scope": "exact_origin_reputation", "origin": "https://" + host + "/"}
    if not api_key:
        return {**base, "status": "not_configured"}
    query = urlencode([("uri", base["origin"]), ("key", api_key)] +
                      [("threatTypes", kind) for kind in THREAT_TYPES])
    try:
        data = fetch(API + "?" + query, min(20, max(1, timeout)))
        if not isinstance(data, dict):
            raise ValueError("invalid response")
        if data == {}:
            return {**base, "status": "collected", "listed": False,
                    "limitation": "No match in this lookup; not proof of safety."}
        threat = data.get("threat")
        if not isinstance(threat, dict):
            raise ValueError("invalid threat response")
        types = threat.get("threatTypes")
        if not isinstance(types, list) or not types or any(t not in THREAT_TYPES for t in types):
            raise ValueError("invalid threat types")
        return {**base, "status": "collected", "listed": True,
                "threat_types": sorted(set(types))}
    except HTTPError as exc:
        return {**base, "status": "error", "http_status": exc.code}
    except (URLError, TimeoutError, OSError, ValueError, TypeError):
        return {**base, "status": "error", "reason": "lookup unavailable or invalid response"}


def main():
    import argparse
    import os
    import unittest
    from unittest.mock import Mock

    class Contract(unittest.TestCase):
        def test_unconfigured(self):
            transport = Mock()
            result = lookup("https://example.org/", "", fetch=transport)
            self.assertEqual(result["status"], "not_configured")
            transport.assert_not_called()

        def test_no_match(self):
            result = lookup("https://example.org/", "synthetic", fetch=Mock(return_value={}))
            self.assertFalse(result["listed"])
            self.assertIn("limitation", result)

        def test_match(self):
            result = lookup("https://example.org/", "synthetic", fetch=Mock(
                return_value={"threat": {"threatTypes": ["MALWARE"]}}))
            self.assertTrue(result["listed"])
            self.assertEqual(result["threat_types"], ["MALWARE"])
            self.assertNotIn("synthetic", json.dumps(result))

        def test_bad_response(self):
            result = lookup("https://example.org/", "synthetic", fetch=Mock(return_value={"unexpected": True}))
            self.assertEqual(result["status"], "error")

        def test_unsafe_input(self):
            for url in ("https://example.org/?secret=x", "https://example.org/path",
                        "http://example.org", "https://user@example.org", "https://127.0.0.1"):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    lookup(url, "synthetic", fetch=Mock())

        def test_provider_failure(self):
            result = lookup("https://example.org/", "synthetic",
                            fetch=Mock(side_effect=URLError("synthetic")))
            self.assertEqual(result["status"], "error")
            self.assertNotIn("synthetic", json.dumps(result))

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", help="Public HTTPS origin to check for known unsafe listings")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Contract)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if not args.origin:
        parser.error("--origin required")
    try:
        result = lookup(args.origin, os.environ.get("GOOGLE_WEB_RISK_API_KEY", ""))
    except ValueError:
        parser.error("expected a plain HTTPS public hostname origin")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "collected" else 2


if __name__ == "__main__":
    raise SystemExit(main())
