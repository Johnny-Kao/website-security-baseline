"""Offline import of operator-reviewed, public evidence summaries.

This module never executes a collector, contacts a site, follows a URL, or
assigns security verdicts. Input is a JSON array of explicitly reviewed
summary records, not raw scanner output. Use --self-test for synthetic QC.
"""
import argparse
import json
import unittest
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

FIELDS = {"source", "source_url", "observed_at", "scope", "kind", "summary"}
SCOPES = {"website", "organization", "historical"}
KINDS = {"published_policy", "public_standard_report", "public_certification",
         "service_availability", "registry_notice"}
MAX_RECORDS = 1000
MAX_BYTES = 2 * 1024 * 1024


def normalize(record):
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError("expected exactly the reviewed summary fields")
    for key, value in record.items():
        limit = 2048 if key in {"summary", "source_url"} else 120
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError("invalid field: " + key)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("control character in field: " + key)
    clean = {k: v.strip() for k, v in record.items()}
    if clean["scope"] not in SCOPES or clean["kind"] not in KINDS:
        raise ValueError("unsupported evidence category")
    url = urlsplit(clean["source_url"])
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment
            or url.port not in {None, 443}):
        raise ValueError("expected a clean HTTPS citation without credentials or query")
    stamp = datetime.fromisoformat(clean["observed_at"].replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    clean["observed_at"] = stamp.astimezone(timezone.utc).isoformat()
    return clean


def import_records(records):
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise ValueError("expected a bounded JSON array")
    unique = {}
    for record in records:
        normalized = normalize(record)
        encoded = json.dumps(normalized, sort_keys=True, ensure_ascii=False)
        identifier = sha256(encoded.encode("utf-8")).hexdigest()
        unique[identifier] = {"evidence_id": identifier, **normalized}
    return {
        "schema_version": "1.0",
        "collection_mode": "offline_reviewed_import",
        "input_count": len(records),
        "unique_count": len(unique),
        "observations": [unique[k] for k in sorted(unique)],
        "limitations": [
            "Operator-reviewed summaries; source authenticity not verified here.",
            "Organization and historical observations are not current website evidence.",
            "No control verdicts or security score are produced.",
        ],
    }


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "source": "Synthetic provider",
            "source_url": "https://example.invalid/policy",
            "observed_at": "2026-12-12T12:00:00+09:00",
            "scope": "organization",
            "kind": "published_policy",
            "summary": "A public policy was listed in a synthetic fixture.",
        }

    def test_duplicates_and_timestamp_normalization(self):
        equivalent = {**self.record, "observed_at": "2026-12-12T03:00:00Z"}
        result = import_records([self.record, equivalent])
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["input_count"], 2)
        self.assertEqual(result["observations"][0]["scope"], "organization")

    def test_scope_not_merged(self):
        result = import_records([self.record, {**self.record, "scope": "website"}])
        self.assertEqual(result["unique_count"], 2)

    def test_no_verdict_field(self):
        with self.assertRaises(ValueError):
            import_records([{**self.record, "status": "PASS"}])

    def test_reject_unclean_urls(self):
        for url in ["http://example.invalid", "https://user:pass@example.invalid",
                    "https://example.invalid/?token=x", "https://example.invalid/#x"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                import_records([{**self.record, "source_url": url}])

    def test_reject_naive_time(self):
        with self.assertRaises(ValueError):
            import_records([{**self.record, "observed_at": "2026-12-12T03:00:00"}])

    def test_deterministic_order(self):
        second = {**self.record, "scope": "historical"}
        self.assertEqual(import_records([self.record, second]),
                         import_records([second, self.record]))

    def test_empty_is_not_failure(self):
        self.assertEqual(import_records([])["unique_count"], 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", type=Path,
                        help="operator-reviewed, redacted JSON array")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(OfflineTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if args.input is None:
        parser.error("input is required unless --self-test is used")
    try:
        with args.input.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("input exceeds size limit")
        result = import_records(json.loads(data))
    except (ValueError, OSError) as exc:
        parser.exit(2, "Import failed: " + str(exc) + "\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
