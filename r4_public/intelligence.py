"""Optional, bounded read-only lookups for publicly published domain intelligence.

Service hosts are hard-coded and validated before connecting. No response redirects,
arbitrary user URLs, third-party crawling, or unpublished data are followed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

CT_HOST = "crt.sh"
CT_FALLBACK_HOST = "api.certspotter.com"
ARCHIVE_HOST = "web.archive.org"
MAX_BODY = 256 * 1024
MAX_NAMES = 48
MAX_ARCHIVES = 24


def _request(host: str, path: str, timeout: float, size: int = MAX_BODY) -> tuple[dict, bytes]:
    # Late import avoids dependency cycle with the main public scanner.
    from .public import _fetch, resolve_public_ips

    addresses = resolve_public_ips(host)
    meta, _, data = _fetch(host, addresses[0], path, secure=True,
                           timeout=timeout, max_bytes=size,
                           accept="application/json,text/plain;q=0.8")
    return meta, data


def _json_from_response(host: str, path: str, timeout: float) -> tuple[dict | list | None, dict]:
    try:
        meta, body = _request(host, path, timeout)
    except (OSError, ValueError) as exc:
        return None, {"status": "error", "reason": type(exc).__name__, "service": host}
    if meta.get("status") != "collected":
        return None, {"status": "error", "reason": meta.get("error_class", "request_failed"), "service": host}
    if meta.get("http_status_code") != 200:
        return None, {"status": "error", "reason": "http_non_200", "http_status_code": meta.get("http_status_code"), "service": host}
    if meta.get("body_truncated"):
        return None, {"status": "error", "reason": "bounded_response_truncated", "service": host}
    try:
        value = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        return None, {"status": "error", "reason": "invalid_json", "service": host}
    return value, {"status": "collected", "service": host, "source_path": path.split("?", 1)[0]}


def collect_ct(hostname: str, timeout: float) -> dict:
    # Exact-domain certificate names, not an unbounded wildcard across unrelated assets.
    # crt.sh may return 502; Cert Spotter has an officially documented,
    # unauthenticated evaluation API for active/unexpired issuances only.
    path = "/?" + urlencode({"q": hostname, "output": "json"})
    value, meta = _json_from_response(CT_HOST, path, timeout)
    source = CT_HOST
    fallback = None
    if meta["status"] != "collected":
        fallback_path = "/v1/issuances?" + urlencode({
            "domain": hostname, "include_subdomains": "true", "expand": "dns_names"
        })
        value, fallback = _json_from_response(CT_FALLBACK_HOST, fallback_path, timeout)
        if fallback["status"] != "collected":
            return {"status": "error", "service": "certificate_transparency",
                    "primary": meta, "fallback": fallback,
                    "reason": "both_public_ct_sources_unavailable"}
        source = CT_FALLBACK_HOST
    if not isinstance(value, list):
        return {"status": "error", "service": source, "reason": "unexpected_json_shape"}
    names: set[str] = set()
    observed_count = 0
    for cert in value[:250]:
        if not isinstance(cert, dict):
            continue
        observed_count += 1
        records = (cert.get("dns_names", []) if source == CT_FALLBACK_HOST
                   else str(cert.get("name_value") or "").splitlines())
        if not isinstance(records, list):
            continue
        for raw in records[:20]:
            if not isinstance(raw, str):
                continue
            name = raw.strip().lower().removeprefix("*.")
            if name == hostname or name.endswith("." + hostname):
                if len(names) < MAX_NAMES:
                    names.add(name)
    return {"status": "collected", "service": source,
            "source": "public_certificate_transparency_view",
            "fallback_used": source == CT_FALLBACK_HOST,
            "coverage_window": "currently_unexpired_certificates_only" if source == CT_FALLBACK_HOST else "published_ct_database_sample",
            "matching_names": sorted(names), "records_examined": observed_count,
            "record_limit": 250, "names_truncated_or_not_exhaustive": len(value) > 250,
            "limitation": "Sources are incomplete and rate-limited; candidate names are not verified owned/live assets"}


def collect_archive(hostname: str, timeout: float) -> dict:
    # Exact root hostname only, bounded results (not a prefix crawl).
    path = "/cdx/search/cdx?" + urlencode({
        "url": f"{hostname}/", "output": "json", "fl": "timestamp,original,statuscode",
        "filter": "statuscode:200", "limit": str(MAX_ARCHIVES + 1)
    })
    value, meta = _json_from_response(ARCHIVE_HOST, path, timeout)
    if meta["status"] != "collected":
        return meta
    if not isinstance(value, list):
        return {"status": "error", "service": ARCHIVE_HOST, "reason": "unexpected_json_shape"}
    result = []
    seen = set()
    for row in value:
        if not isinstance(row, list) or len(row) < 3 or row[0] == "timestamp":
            continue
        timestamp, url, code = map(str, row[:3])
        parsed = urlsplit(url)
        if parsed.hostname != hostname or parsed.scheme not in ("http", "https"):
            continue
        # Archived paths may embed email addresses, account IDs or one-time
        # tokens. Never persist them, including as reversible-looking hashes.
        path = parsed.path or "/"
        path_kind = "root" if path == "/" else "non_root"
        depth = min(len([part for part in path.split("/") if part]), 10)
        key = (timestamp[:20], path_kind, depth)
        if key in seen:
            continue
        seen.add(key)
        # Only coarse path shape; no historical raw URLs or URL components.
        result.append({"timestamp": timestamp[:20], "path_kind": path_kind,
                       "path_depth_capped": depth, "status": code[:4]})
        if len(result) >= MAX_ARCHIVES:
            break
    return {"status": "collected", "service": ARCHIVE_HOST,
            "captures": result, "capture_count": len(result),
            "limitation": "Archive is sampled and incomplete; it is not a live surface scan"}


def load_local_feed(path: Path, hostname: str, *, category: str = "unspecified",
                    max_bytes: int = 4 * 1024 * 1024) -> dict:
    """Use an explicitly supplied public reputation feed already downloaded by operator.

    Input: one hostname/URL per line (public data, no auth). No automatic feed
    downloads, and no feed entries are copied into the observation report.
    """
    if category not in {"unspecified", "malware", "phishing"}:
        raise ValueError("Unsupported public threat feed category")
    stat = path.stat()
    if not path.is_file() or stat.st_size > max_bytes:
        raise ValueError("Public threat-intelligence feed must be a regular file <=4 MiB")
    raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError("Threat feed exceeds size limit")
    data = raw.decode("utf-8-sig", errors="replace")
    matched = 0
    inspected = 0
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or len(line) > 2048:
            continue
        try:
            candidate = urlsplit(line if "://" in line else "//" + line)
            host = candidate.hostname
        except ValueError:
            continue
        if host:
            inspected += 1
            try:
                normalized = host.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                continue
            if normalized == hostname:
                matched += 1
    return {
        "status": "collected", "source": "operator_supplied_public_indicator_feed",
        "feed_sha256": hashlib.sha256(raw).hexdigest(), "entries_examined": inspected,
        "feed_category_operator_declared": category,
        "exact_hostname_matches": matched,
        "malware_matches": matched if category == "malware" else 0,
        "phishing_matches": matched if category == "phishing" else 0,
        "limitation": "No matches cannot establish clean reputation; source accuracy and freshness not independently validated",
    }


def collect_intel(hostname: str, *, timeout: float, enabled: bool = False,
                  feed_file: Path | None = None,
                  feed_category: str = "unspecified") -> dict[str, dict]:
    result: dict[str, dict] = {
        "ct": {"status": "not_attempted", "reason": "Opt-in public CT lookup disabled"},
        "archive": {"status": "not_attempted", "reason": "Opt-in public archive lookup disabled"},
        "reputation_feed": {"status": "not_attempted", "reason": "No public feed provided"},
    }
    if enabled:
        result["ct"] = collect_ct(hostname, timeout)
        result["archive"] = collect_archive(hostname, timeout)
    if feed_file is not None:
        try:
            result["reputation_feed"] = load_local_feed(feed_file, hostname,
                                                        category=feed_category)
        except (OSError, ValueError) as exc:
            result["reputation_feed"] = {"status": "error", "reason": type(exc).__name__}
    return result
