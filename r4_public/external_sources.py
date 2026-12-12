"""Read-only adapters for independently indexed public website observations.

Both providers are queried over pinned, verified HTTPS connections using
existing WSB transport. No third-party scan submissions, arbitrary URLs,
credential use, query-path retention, or security verdicts.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlencode, urlsplit

URLSCAN_HOST = "urlscan.io"
COMMONCRAWL_HOST = "index.commoncrawl.org"
MAX_SNAPSHOTS = 5
MAX_CDX_RECORDS = 10
SCAN_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
INDEX_ID = re.compile(r"^CC-MAIN-\d{4}-\d{2}$")


def _public_page_kind(url: str, hostname: str) -> str | None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if (parsed.scheme not in ("http", "https")
            or parsed.hostname != hostname or parsed.username or parsed.password
            or port not in (None, 80 if parsed.scheme == "http" else 443)):
        return None
    path = parsed.path.lower() or "/"
    if path == "/":
        return "root"
    if re.search(r"/(?:admin|login|account|users|purchase|billing|checkout)(?:/|$)", path):
        return "account_or_transaction_path"
    if re.search(
        r"(?:privacy|policy|security|vulnerability|advisory|terms|supplier|legal|notice)",
        path,
    ):
        return "public_policy_or_notice_path"
    if path.startswith(("/articles/", "/news/", "/topics/")):
        return "news_article_path"
    return "other_public_path"


def collect_urlscan(hostname: str, timeout: float) -> dict:
    """Search already-existing public scan records; never submit a new scan."""
    from .intelligence import _json_from_response

    path = "/api/v1/search/?" + urlencode({
        "q": f"page.domain.keyword:{hostname}",
        "size": str(MAX_SNAPSHOTS),
    })
    payload, metadata = _json_from_response(URLSCAN_HOST, path, timeout)
    if metadata.get("status") != "collected":
        return {**metadata, "provider": "urlscan.io",
                "operation": "public_search_only", "results": []}
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return {"status": "error", "provider": "urlscan.io",
                "reason": "unexpected_json_shape", "results": []}
    snapshots = []
    for raw in payload["results"][:MAX_SNAPSHOTS]:
        if not isinstance(raw, dict):
            continue
        page = raw.get("page") or {}
        task = raw.get("task") or {}
        if not isinstance(page, dict) or not isinstance(task, dict):
            continue
        if str(page.get("domain") or "").lower() != hostname:
            continue
        if task.get("visibility") not in (None, "public"):
            continue
        uuid = str(task.get("uuid") or "")
        if not SCAN_UUID.fullmatch(uuid):
            continue
        kind = _public_page_kind(str(page.get("url") or ""), hostname)
        if not kind:
            continue
        status = page.get("status")
        snapshots.append({
            "observed_at_utc": str(task.get("time") or "")[:25],
            "public_result_url": "https://urlscan.io/result/" + uuid.lower() + "/",
            "page_kind": kind,
            "historical_http_status": str(status)[:4] if status is not None else None,
        })
    return {
        "status": "collected",
        "provider": "urlscan.io", "operation": "public_search_only",
        "query_endpoint": "https://urlscan.io/api/v1/search/",
        "sample_size_limit": MAX_SNAPSHOTS,
        "search_date_limit_days": payload.get("search_date_limit_days")
            if type(payload.get("search_date_limit_days")) is int else None,
        "results": snapshots,
        "result_count": len(snapshots),
        "limitation": "Historical third-party observations, possibly absent or stale; not a live control check",
    }


def collect_urlscan_result(hostname: str, snapshot: dict, timeout: float) -> dict:
    """Reuse one existing public urlscan result's Wappalyzer and link-domain list.

    The original provider JSON can contain cookies, identifiers and URLs. It
    is parsed temporarily and never stored: only two whitelisted derived
    fields with source provenance survive into the report.
    """
    from .intelligence import _request
    from .public import normalize_target

    source_url = str(snapshot.get("public_result_url") or "")
    prefix = "https://urlscan.io/result/"
    suffix = source_url[len(prefix):].strip("/") if source_url.startswith(prefix) else ""
    if not SCAN_UUID.fullmatch(suffix) or source_url != prefix + suffix + "/":
        return {"status": "error", "reason": "invalid_public_scan_reference"}
    path = "/api/v1/result/" + suffix + "/"
    try:
        meta, body = _request(URLSCAN_HOST, path, timeout, size=2 * 1024 * 1024)
    except (OSError, ValueError) as exc:
        return {"status": "error", "reason": type(exc).__name__}
    if meta.get("status") != "collected" or meta.get("http_status_code") != 200:
        return {"status": "error", "reason": "public_result_unavailable",
                "http_status_code": meta.get("http_status_code")}
    if meta.get("body_truncated"):
        return {"status": "error", "reason": "bounded_result_too_large"}
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        return {"status": "error", "reason": "invalid_result_json"}
    if not isinstance(payload, dict):
        return {"status": "error", "reason": "unexpected_result_shape"}
    page = payload.get("page") or {}
    task = payload.get("task") or {}
    if (not isinstance(page, dict) or not isinstance(task, dict)
            or str(page.get("domain") or "").lower() != hostname
            or str(task.get("uuid") or "").lower() != suffix.lower()
            or task.get("visibility") not in (None, "public")):
        return {"status": "error", "reason": "result_identity_mismatch"}
    metadata = payload.get("meta")
    processors = metadata.get("processors") if isinstance(metadata, dict) else None
    processors = processors if isinstance(processors, dict) else {}
    wappalyzer = processors.get("wappa")
    wappa = wappalyzer.get("data") if isinstance(wappalyzer, dict) else []
    technologies = set()
    if isinstance(wappa, list):
        for entry in wappa[:200]:
            app = entry.get("app") if isinstance(entry, dict) else None
            if (isinstance(app, str) and len(app) <= 64
                    and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 ._+()/&-]{0,63}", app)):
                technologies.add(app)
                if len(technologies) >= 24:
                    break
    lists = payload.get("lists")
    links = lists.get("linkDomains") if isinstance(lists, dict) else []
    link_hosts = set()
    if isinstance(links, list):
        for name in links[:200]:
            if not isinstance(name, str):
                continue
            try:
                host = normalize_target(name)
            except ValueError:
                continue
            if host != hostname and len(link_hosts) < 24:
                link_hosts.add(host)
    return {
        "status": "collected",
        "source": source_url,
        "observed_at_utc": str(task.get("time") or "")[:25],
        "technologies_detected": sorted(technologies),
        "external_link_hostnames": sorted(link_hosts),
        "technologies_sampled": len(technologies),
        "linked_hostnames_sampled": len(link_hosts),
        "interpretation": "Provider's historical fully-rendered scan; not live website confirmation",
    }


def collect_commoncrawl(hostname: str, timeout: float) -> dict:
    """Query the latest Common Crawl CDX index once; do not fetch archived pages."""
    from .intelligence import _request

    base = {"provider": "Common Crawl", "operation": "public_cdx_lookup",
            "records": [], "record_limit": MAX_CDX_RECORDS}
    try:
        meta, data = _request(COMMONCRAWL_HOST, "/collinfo.json", timeout, size=64 * 1024)
    except (OSError, ValueError) as exc:
        return {**base, "status": "error", "reason": type(exc).__name__}
    if meta.get("status") != "collected" or meta.get("http_status_code") != 200:
        return {**base, "status": "error", "reason": "index_catalog_unavailable",
                "http_status_code": meta.get("http_status_code")}
    if meta.get("body_truncated"):
        return {**base, "status": "error", "reason": "index_catalog_truncated"}
    try:
        catalog = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeError):
        return {**base, "status": "error", "reason": "invalid_catalog_json"}
    if not isinstance(catalog, list):
        return {**base, "status": "error", "reason": "invalid_catalog_shape"}
    indexes = sorted(
        {item["id"] for item in catalog[:200] if isinstance(item, dict)
         and isinstance(item.get("id"), str)
         and INDEX_ID.fullmatch(item["id"])},
        reverse=True,
    )
    if not indexes:
        return {**base, "status": "error", "reason": "no_usable_public_index"}
    index = indexes[0]
    path = "/" + index + "-index?" + urlencode({
        "url": hostname + "/*",
        "output": "json",
        "filter": "status:200",
        "limit": str(MAX_CDX_RECORDS),
    })
    query_url = "https://" + COMMONCRAWL_HOST + path
    try:
        response, body = _request(COMMONCRAWL_HOST, path, timeout, size=128 * 1024)
    except (OSError, ValueError) as exc:
        return {**base, "status": "error", "index": index,
                "query_url": query_url, "reason": type(exc).__name__}
    if response.get("status") != "collected" or response.get("http_status_code") != 200:
        return {**base, "status": "error", "index": index,
                "query_url": query_url, "reason": "cdx_unavailable",
                "http_status_code": response.get("http_status_code")}
    if response.get("body_truncated"):
        return {**base, "status": "error", "index": index,
                "query_url": query_url, "reason": "cdx_response_truncated"}
    records = []
    rejected = 0
    for raw_line in body.decode("utf-8", errors="replace").splitlines()[:MAX_CDX_RECORDS]:
        try:
            row = json.loads(raw_line)
        except ValueError:
            rejected += 1
            continue
        if not isinstance(row, dict):
            rejected += 1
            continue
        kind = _public_page_kind(str(row.get("url") or ""), hostname)
        if not kind:
            rejected += 1
            continue
        # Never retain raw crawled paths, query strings or archived source text.
        records.append({
            "page_kind": kind,
            "archived_at_utc": str(row.get("timestamp") or "")[:14],
            "historical_http_status": str(row.get("status") or "")[:4],
        })
    return {
        **base, "status": "collected", "index": index,
        "query_url": query_url, "records": records,
        "record_count": len(records), "rejected_records": rejected,
        "limitation": "A sampled historic CDX index, not a full crawl, current security check, or ownership proof",
    }


def collect_public_indexes(hostname: str, timeout: float, *, enabled: bool = False) -> dict:
    """Provider failures are independent and never block the original report."""
    result = {
        "status": "not_attempted",
        "urlscan": {"status": "not_attempted", "reason": "Opt-in public index search disabled"},
        "commoncrawl": {"status": "not_attempted", "reason": "Opt-in public index search disabled"},
        "max_provider_requests": 4,
    }
    if not enabled:
        return result
    for key, collector in (
        ("urlscan", collect_urlscan), ("commoncrawl", collect_commoncrawl)
    ):
        try:
            result[key] = collector(hostname, timeout)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            result[key] = {"status": "error", "reason": type(exc).__name__}
    snapshots = result.get("urlscan", {}).get("results") or []
    if result.get("urlscan", {}).get("status") == "collected" and snapshots:
        # Prefer a homepage result, rather than an arbitrary article. Exactly
        # one previously published scan may be inspected; never submit a scan.
        sample = next((s for s in snapshots if s.get("page_kind") == "root"), snapshots[0])
        try:
            result["urlscan"]["public_result_detail"] = collect_urlscan_result(
                hostname, sample, timeout
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            result["urlscan"]["public_result_detail"] = {
                "status": "error", "reason": type(exc).__name__
            }
    states = [result[key]["status"] for key in ("urlscan", "commoncrawl")]
    result["status"] = (
        "collected" if all(status == "collected" for status in states)
        else "partial" if "collected" in states else "error"
    )
    result["interpretation"] = (
        "Public third-party indexed historical data only; do not promote to live control evidence"
    )
    return result
