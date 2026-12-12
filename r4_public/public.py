"""Bounded external black-box *information gathering* for one public host.

It deliberately does not authenticate, submit forms, fuzz, execute JavaScript,
scan ports, follow arbitrary links, or issue a security/compliance verdict.
Only report-safe summaries are retained; response bodies are discarded.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from .mapping import load_mapping, project_controls, summarize

TIMEOUT = 5.0
MAX_HTML_BYTES = 256 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_SITEMAP_BYTES = 128 * 1024
MAX_ASSET_BYTES = 128 * 1024
MAX_REQUESTS = 36
MAX_LINKS = 80
MAX_CRAWL_PAGES = 20
MAX_ASSETS = 12
RDAP_BOOTSTRAP = {
    "com": ("rdap.verisign.com", "/com/v1/domain/{}"),
    "net": ("rdap.verisign.com", "/net/v1/domain/{}"),
}
IANA_RDAP_HOST = "data.iana.org"
IANA_RDAP_PATH = "/rdap/dns.json"
HTTP_HEADERS = {"strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "access-control-allow-methods", "cache-control",
    "pragma", "expires", "content-type", "server", "x-powered-by",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "location"}
DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
EXCLUDED_SUFFIXES = (".local", ".localhost", ".internal", ".invalid", ".test", ".example")
SENSITIVE_PATH = re.compile(r"/(?:admin|login|logout|signin|signout|account|checkout|cart|payment|purchase|subscribe|subscriptions?|settings|billing|users?/(?:me|account|settings|profile|billing))(?:/|$)", re.I)
LEGAL_WORDS = re.compile(
    r"privacy|terms|legal|cookie|accessibility|security|imprint|gdpr"
    r"|個人情報|プライバシー|利用規約|セキュリティ|お問い合わせ|委託|調達",
    re.I,
)
PUBLIC_DISCLOSURE_WORDS = re.compile(
    r"privacy|privacypolicy|terms|security|vulnerabilit|status|incident|"
    r"release|changelog|audit|iso.?27001|supplier|subprocessor|github\.com|gitlab\.com|"
    r"個人情報|プライバシー|利用規約|セキュリティ|脆弱性|障害情報|監査|"
    r"第三者評価|外部認証|委託先|サプライヤー|調達|リリース|お問い合わせ",
    re.I,
)


class PublicTargetError(ValueError):
    """Refused target/redirect: not explicitly safe public hostname."""


def normalize_target(text: str) -> str:
    """Accept a public hostname or HTTP(S) URL; inspect origin, not URL path."""
    if not isinstance(text, str) or not text.strip():
        raise PublicTargetError("Expected a public hostname")
    text = text.strip()
    if "://" in text:
        parsed = urlsplit(text)
        # User-pasted page URLs are accepted, but no path/query/fragment is
        # requested or retained. This collector observes the public origin.
        if (parsed.scheme.lower() not in {"https", "http"} or parsed.username
                or parsed.password or parsed.port not in (
                    None, 443 if parsed.scheme.lower() == "https" else 80
                )):
            raise PublicTargetError("Use a public HTTP(S) URL without credentials or custom port")
        hostname = parsed.hostname or ""
    else:
        if any(c in text for c in ("/", "?", "#", "@", ":", "\\", " ")):
            raise PublicTargetError("Use a hostname without path, port or credentials")
        hostname = text
    hostname = hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise PublicTargetError("Only public domain hostnames are supported; direct IP literals are excluded")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PublicTargetError("Invalid IDN hostname") from exc
    labels = hostname.split(".")
    if (len(hostname) > 253 or len(labels) < 2 or any(len(x) > 63 or not DOMAIN_LABEL.fullmatch(x) for x in labels)
            or hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(EXCLUDED_SUFFIXES)):
        raise PublicTargetError("Target must be a valid externally resolvable public domain")
    return hostname


def resolve_public_ips(hostname: str) -> list[str]:
    """Resolve once and fail closed if any answer is non-global (DNS rebinding defense)."""
    try:
        answers = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PublicTargetError(f"Cannot resolve target: {type(exc).__name__}") from exc
    raw = sorted({item[4][0].split("%")[0] for item in answers})
    addresses = [ipaddress.ip_address(item) for item in raw]
    if not addresses:
        raise PublicTargetError("No DNS addresses returned")
    if not all(item.is_global for item in addresses):
        raise PublicTargetError("Refusing DNS target with private, loopback or reserved address")
    return [str(item) for item in sorted(addresses, key=lambda x: (x.version != 4, int(x)))]


def _safe_url(value: str, base: str) -> str | None:
    """Normalize public web URL metadata and remove query/fragment tokens."""
    if not isinstance(value, str) or len(value) > 4096:
        return None
    raw = value.strip()
    if not raw or raw.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return None
    try:
        parsed = urlsplit(urljoin(base, raw))
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password:
        return None
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    authority = host if port is None else f"{host}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path[:500] or "/", "", ""))


def _same_registrable_domain(first: str, second: str) -> bool:
    """Only same-host or canonical www redirect; no approximate public-suffix trust."""
    first, second = first.lower().rstrip("."), second.lower().rstrip(".")
    return first == second or second == "www." + first or first == "www." + second


def _safe_same_host_path(value: str, base: str, hostname: str) -> str | None:
    cleaned = _safe_url(value, base)
    if not cleaned:
        return None
    parsed = urlsplit(cleaned)
    if parsed.scheme != "https" or parsed.hostname != hostname or parsed.port not in (None, 443):
        return None
    if SENSITIVE_PATH.search(parsed.path):
        return None
    return parsed.path or "/"


def _cookies_from_headers(pairs: list[tuple[str, str]]) -> list[dict]:
    result = []
    for key, value in pairs:
        if key.lower() != "set-cookie" or len(result) >= 32:
            continue
        pieces = value.split(";")
        name = pieces[0].split("=", 1)[0].strip()
        if not name or len(name) > 100:
            continue
        flags = {part.split("=", 1)[0].strip().lower(): part.split("=", 1)[1].strip() if "=" in part else True for part in pieces[1:]}
        result.append({"name": name, "secure": "secure" in flags, "http_only": "httponly" in flags,
                       "same_site": str(flags.get("samesite", ""))[:24], "domain": str(flags.get("domain", ""))[:128],
                       "path": str(flags.get("path", ""))[:128], "value": "[REDACTED]"})
    return result


def _safe_headers(pairs: list[tuple[str, str]], hostname: str, scheme: str = "https") -> dict[str, str | bool | None]:
    result: dict[str, str | bool | None] = {name: None for name in sorted(HTTP_HEADERS)}
    for name, value in pairs:
        key = name.lower().strip()
        if key not in result or result[key] is not None:
            continue
        if key == "location":
            base = f"{scheme}://{hostname}/"
            result[key] = _safe_url(value, base)
            try:
                raw_location = urlsplit(urljoin(base, value))
                result["location_had_query_or_fragment"] = bool(
                    raw_location.query or raw_location.fragment
                )
            except ValueError:
                result["location_had_query_or_fragment"] = True
            continue
        clean = value.replace("\r", " ").replace("\n", " ")[:2048]
        if key.startswith("content-security-policy"):
            clean = re.sub(r"(?i)nonce-[a-z0-9+/=_-]+", "nonce-[REDACTED]", clean)
            clean = re.sub(r"(?i)(https?://[^\s;?#]+)\?[^\s;]+", r"\1?[QUERY_REDACTED]", clean)
        result[key] = clean
    return result


class ResourceParser(HTMLParser):
    """Inventory links/forms/resources only; it stores no text or HTML body."""
    def __init__(self, hostname: str, base_url: str | None = None):
        super().__init__(convert_charrefs=True)
        self.hostname = hostname
        self.origin = base_url or f"https://{hostname}/"
        self.resources: dict[str, list[dict]] = {"scripts": [], "stylesheets": [], "iframes": [], "links": [], "forms": []}
        self._anchor: dict | None = None
        self.generator: str | None = None

    @staticmethod
    def _is_disclosure_link(row: dict) -> bool:
        url = row.get("url") or ""
        path = urlsplit(url).path.lower()
        if re.match(r"^/(?:articles|pickup|topics|ranking)(?:/|$)", path):
            return False
        return bool(PUBLIC_DISCLOSURE_WORDS.search(url + " " + str(row.get("text") or "")))

    def _append(self, category: str, row: dict) -> None:
        items = self.resources[category]
        if len(items) < MAX_LINKS:
            items.append(row)
            return
        if category != "links" or not self._is_disclosure_link(row):
            return
        # Prefer high-signal footer disclosure links over repeated news titles,
        # without increasing report size or following any additional URLs.
        if any(old.get("url") == row.get("url") for old in items):
            return
        for position in range(len(items) - 1, -1, -1):
            if not self._is_disclosure_link(items[position]):
                items[position] = row
                break

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]):
        attrs = dict(attributes)
        if tag == "a":
            dest = _safe_url(attrs.get("href") or "", self.origin)
            self._anchor = {"url": dest, "text": ""} if dest else None
        elif tag == "script":
            dest = _safe_url(attrs.get("src") or "", self.origin)
            if dest: self._append("scripts", {"url": dest, "integrity_present": bool(attrs.get("integrity"))})
        elif tag == "link" and "stylesheet" in (attrs.get("rel") or "").lower():
            dest = _safe_url(attrs.get("href") or "", self.origin)
            if dest: self._append("stylesheets", {"url": dest, "integrity_present": bool(attrs.get("integrity"))})
        elif tag == "iframe":
            dest = _safe_url(attrs.get("src") or "", self.origin)
            if dest: self._append("iframes", {"url": dest})
        elif tag == "form":
            dest = _safe_url(attrs.get("action") or "", self.origin)
            if dest: self._append("forms", {"url": dest, "method": str(attrs.get("method") or "GET").upper()[:10]})
        elif tag == "meta" and str(attrs.get("name") or "").lower() == "generator":
            self.generator = str(attrs.get("content") or "").replace("\n", " ")[:120] or None

    def handle_data(self, data: str):
        if self._anchor is not None and len(self._anchor["text"]) < 120:
            self._anchor["text"] += data.strip()[:120]

    def handle_endtag(self, tag: str):
        if tag == "a" and self._anchor is not None:
            self._append("links", {"url": self._anchor["url"], "text": self._anchor["text"][:120]})
            self._anchor = None

    def facts(self) -> dict:
        externals = sorted({urlsplit(item["url"]).hostname for rows in self.resources.values() for item in rows if urlsplit(item["url"]).hostname != self.hostname})
        insecure = sorted({item["url"] for rows in self.resources.values() for item in rows if item["url"].startswith("http://")})
        return {"resources": self.resources, "external_hostnames": externals[:MAX_LINKS], "referenced_http_urls": insecure[:MAX_LINKS], "generator_hint": self.generator, "links_are_not_fetched": True}


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip
    def connect(self):
        raw = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        try: self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close(); raise


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, timeout=timeout); self._pinned_ip = ip
    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)


def _tls_details(sock) -> dict:
    cert = sock.getpeercert()
    return {"status": "collected", "trust_checked_by": "Python local trust store with hostname verification",
            "negotiated_protocol": sock.version(), "negotiated_cipher": (sock.cipher() or [None])[0],
            "certificate": {"subject": cert.get("subject", []), "issuer": cert.get("issuer", []),
                            "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
                            "subject_alt_names": cert.get("subjectAltName", [])[:50]},
            "limitation": "One verified TLS handshake; not a complete cipher/protocol or endpoint enumeration"}


def _fetch(hostname: str, ip: str, path: str, *, secure: bool, timeout: float, max_bytes: int,
           accept: str = "text/html,text/plain;q=0.9,*/*;q=0.5") -> tuple[dict, dict | None, bytes]:
    """One pinned GET. Caller supplies only fixed or validated relative paths."""
    con = PinnedHTTPSConnection(hostname, ip, timeout) if secure else PinnedHTTPConnection(hostname, ip, timeout)
    tls = None
    try:
        con.request("GET", path, headers={"User-Agent": "WSB-Public-Observation/1.0", "Accept-Encoding": "identity", "Accept": accept, "Connection": "close"})
        if secure and con.sock: tls = _tls_details(con.sock)
        response = con.getresponse(); pairs = response.getheaders(); body = response.read(max_bytes + 1)
        return ({"status": "collected", "http_status_code": response.status,
                 "response_headers": _safe_headers(pairs, hostname, "https" if secure else "http"),
                 "cookie_attributes": _cookies_from_headers(pairs), "bytes_read": min(len(body), max_bytes),
                 "body_truncated": len(body) > max_bytes, "ip_connected": ip, "redirects_followed": False}, tls, body[:max_bytes])
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        item = {"status": "error", "error_class": type(exc).__name__, "ip_connected": ip}
        return item, (item.copy() if secure and tls is None else tls), b""
    finally:
        con.close()


def _parse_html(meta: dict, body: bytes, hostname: str, base_url: str | None = None) -> dict:
    if meta.get("status") != "collected": return {"status": "not_attempted", "reason": "HTTPS response not collected"}
    if "text/html" not in (meta.get("response_headers", {}).get("content-type") or "").lower(): return {"status": "not_attempted", "reason": "Response not declared HTML"}
    try:
        parser = ResourceParser(hostname, base_url); parser.feed(body.decode("utf-8", errors="replace"))
    except (ValueError, RuntimeError) as exc:
        return {"status": "error", "error_class": type(exc).__name__}
    return {"status": "collected", **parser.facts()}


def _security_txt(meta: dict, raw: bytes, hostname: str) -> dict:
    if meta.get("status") != "collected": return {"status": "error", "reason": "security.txt fetch failed"}
    result = {"status": "collected", "http_status_code": meta["http_status_code"], "found": meta["http_status_code"] == 200, "fields": {}, "redirects_followed": False}
    if not result["found"]:
        result["location"] = meta.get("response_headers", {}).get("location"); return result
    for line in raw.decode("utf-8", errors="replace").splitlines()[:200]:
        key, separator, value = line.partition(":"); key = key.strip().lower()
        if not separator or key not in {"contact", "expires", "canonical", "encryption", "policy"}: continue
        value = value.strip()[:256]
        if key in {"canonical", "policy", "encryption"} or (key == "contact" and value.lower().startswith(("http://", "https://"))): value = _safe_url(value, f"https://{hostname}/") or "[invalid URL]"
        result["fields"].setdefault(key, [])
        if len(result["fields"][key]) < 12: result["fields"][key].append(value)
    return result


def _safe_dns_value(qtype: str, value: str) -> str:
    value = value.replace("\r", " ").replace("\n", " ")[:350]
    if qtype == "TXT" and not value.lower().startswith("v=spf1"): return "[REDACTED_TEXT_RECORD]"
    return re.sub(r"(?i)(token|secret|key|password)=[^\s;]+", r"\1=[REDACTED]", value)


def _dns_details(hostname: str, ips: list[str], timeout: float) -> dict:
    result = {"status": "partial", "addresses": {"A": [ip for ip in ips if ipaddress.ip_address(ip).version == 4], "AAAA": [ip for ip in ips if ipaddress.ip_address(ip).version == 6]}, "records": {}, "notes": "Pinned target resolution plus bounded DNS record lookups; not a zone inventory"}
    try:
        import dns.exception  # type: ignore[import-not-found]
        import dns.resolver  # type: ignore[import-not-found]
    except ImportError:
        result["dependency"] = "dnspython absent; extended DNS queries not attempted"; return result
    queries = [(hostname, "A"), (hostname, "AAAA"), (hostname, "CAA"), (hostname, "NS"), (hostname, "MX"), (hostname, "TXT"), (hostname, "SPF"), ("_dmarc." + hostname, "TXT"), (hostname, "DS"), (hostname, "DNSKEY"), (hostname, "CNAME")]
    for name, qtype in queries:
        label = "DMARC" if name.startswith("_dmarc.") else qtype
        try:
            answers = dns.resolver.resolve(name, qtype, lifetime=timeout)
            values = [_safe_dns_value(label, str(rr)) for rr in answers][:30]
            result["records"][label] = {"status": "answered", "values": values}
        except dns.resolver.NoAnswer: result["records"][label] = {"status": "no_answer", "values": []}
        except dns.resolver.NXDOMAIN: result["records"][label] = {"status": "nxdomain", "values": []}
        except dns.exception.DNSException as exc: result["records"][label] = {"status": "error", "error_class": type(exc).__name__}
    result["status"] = "collected" if all(row["status"] != "error" for row in result["records"].values()) else "partial"
    return result


def _select_iana_rdap_service(hostname: str, source: dict) -> tuple[str, str] | None:
    """Choose the longest matching IANA RDAP service; fail closed on unsafe URLs."""
    matches = []
    for item in source.get("services", []):
        if not isinstance(item, list) or len(item) != 2:
            continue
        suffixes, urls = item
        if not isinstance(suffixes, list) or not isinstance(urls, list):
            continue
        for suffix in suffixes:
            if not isinstance(suffix, str):
                continue
            suffix = suffix.lstrip(".").lower()
            if hostname != suffix and not hostname.endswith("." + suffix):
                continue
            for url in urls:
                if not isinstance(url, str):
                    continue
                try:
                    parsed = urlsplit(url)
                    server = normalize_target(parsed.hostname or "")
                    port = parsed.port
                except (ValueError, PublicTargetError):
                    continue
                prefix = parsed.path or "/"
                if (parsed.scheme != "https" or port not in (None, 443)
                        or parsed.username or parsed.password or parsed.query or parsed.fragment
                        or len(prefix) > 180 or not re.fullmatch(r"/[A-Za-z0-9._~/-]*", prefix)
                        or any(seg in (".", "..") for seg in prefix.split("/"))):
                    continue
                matches.append((len(suffix.split(".")), server,
                                prefix.rstrip("/") + "/domain/{}"))
    if not matches:
        return None
    _, server, template = sorted(matches, key=lambda row: -row[0])[0]
    return server, template


def _rdap_service(hostname: str, timeout: float) -> tuple[str, str, str] | dict:
    tld = hostname.rsplit(".", 1)[-1]
    if tld in RDAP_BOOTSTRAP:
        server, template = RDAP_BOOTSTRAP[tld]
        return server, template, "fixed_verisign"
    try:
        ips = resolve_public_ips(IANA_RDAP_HOST)
    except PublicTargetError as exc:
        return {"status": "error", "reason": "iana_bootstrap_dns_error", "error_class": type(exc).__name__}
    meta, _, body = _fetch(IANA_RDAP_HOST, ips[0], IANA_RDAP_PATH, secure=True,
                           timeout=timeout, max_bytes=512 * 1024,
                           accept="application/json")
    if (meta.get("status") != "collected" or meta.get("http_status_code") != 200
            or meta.get("body_truncated")):
        return {"status": "error", "reason": "iana_bootstrap_unavailable",
                "http_status_code": meta.get("http_status_code")}
    try:
        registry = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        return {"status": "error", "reason": "iana_bootstrap_not_json"}
    if not isinstance(registry, dict) or not isinstance(registry.get("services"), list):
        return {"status": "error", "reason": "invalid_iana_bootstrap"}
    service = _select_iana_rdap_service(hostname, registry)
    if service is None:
        return {"status": "not_attempted", "reason": "No safe IANA registry service for TLD"}
    return *service, "iana_rfc9224"


def _rdap_details(hostname: str, timeout: float) -> dict:
    selected = _rdap_service(hostname, timeout)
    if isinstance(selected, dict):
        return selected
    server, template, bootstrap_source = selected
    try: ips = resolve_public_ips(server)
    except PublicTargetError as exc: return {"status": "error", "error_class": type(exc).__name__, "reason": "Bootstrap RDAP server unavailable"}
    meta, _, body = _fetch(server, ips[0], template.format(hostname), secure=True, timeout=timeout, max_bytes=MAX_TEXT_BYTES, accept="application/rdap+json,application/json;q=0.9")
    if meta["status"] != "collected": return {"status": "error", "request": meta, "bootstrap": server}
    if meta.get("http_status_code") != 200 or meta.get("body_truncated"):
        return {"status": "error", "bootstrap": server,
                "http_status_code": meta.get("http_status_code"),
                "reason": "RDAP returned a non-200 or truncated response"}
    try: raw = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeError) as exc: return {"status": "error", "error_class": type(exc).__name__, "bootstrap": server}
    if not isinstance(raw, dict):
        return {"status": "error", "reason": "Unexpected RDAP JSON type", "bootstrap": server}
    raw_events = raw.get("events")
    raw_entities = raw.get("entities")
    raw_statuses = raw.get("status")
    if not isinstance(raw_events, list): raw_events = []
    if not isinstance(raw_entities, list): raw_entities = []
    if not isinstance(raw_statuses, list): raw_statuses = []
    events = [{"action": str(item.get("eventAction", ""))[:80], "date": str(item.get("eventDate", ""))[:80]} for item in raw_events[:20] if isinstance(item, dict)]
    registrar = ""
    for entity in raw_entities[:20]:
        if isinstance(entity, dict) and "registrar" in entity.get("roles", []):
            registrar = str(entity.get("handle") or "published registrar entity")[:160]; break
    return {"status": "collected", "bootstrap": server, "bootstrap_source": bootstrap_source,
            "domain": str(raw.get("ldhName", hostname))[:253].lower(), "registrar": registrar or None,
            "events": events, "statuses": [str(x)[:80] for x in raw_statuses[:20]], "ip_connected": ips[0], "raw_response_stored": False}


def _robots(meta: dict, raw: bytes, hostname: str) -> dict:
    if meta.get("status") != "collected": return {"status": "error", "reason": "robots.txt fetch failed"}
    sitemaps = []
    for line in raw.decode("utf-8", errors="replace").splitlines()[:500]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "sitemap":
            path = _safe_same_host_path(value.strip(), f"https://{hostname}/robots.txt", hostname)
            if path and len(sitemaps) < 8: sitemaps.append(path)
    return {"status": "collected", "http_status_code": meta["http_status_code"], "found": meta["http_status_code"] == 200, "same_host_sitemaps": sitemaps}


def _sitemap(meta: dict, raw: bytes, hostname: str) -> dict:
    if meta.get("status") != "collected": return {"status": "error", "reason": "sitemap fetch failed"}
    urls = []
    for candidate in re.findall(r"<loc[^>]*>\s*(.*?)\s*</loc>", raw.decode("utf-8", errors="replace"), flags=re.I | re.S):
        path = _safe_same_host_path(candidate, f"https://{hostname}/sitemap.xml", hostname)
        if path and path not in urls and len(urls) < MAX_LINKS: urls.append(path)
    kind = ("sitemap_index" if re.search(r"<(?:[\\w.-]+:)?sitemapindex(?:\\s|>)",
                                         raw[:2048].decode("utf-8", errors="replace"), re.I)
            else "urlset")
    return {"status": "collected", "http_status_code": meta["http_status_code"],
            "url_count": len(urls) if kind == "urlset" else 0,
            "same_host_urls": urls if kind == "urlset" else [],
            "child_sitemap_paths": urls if kind == "sitemap_index" else [],
            "document_kind": kind, "body_truncated": meta.get("body_truncated", False),
            "body_stored": False}


def _discover_robots_sitemaps(hostname: str, ip: str, robots: dict,
                             initial_sitemap: dict, *, timeout: float,
                             request_budget: int) -> dict:
    """Follow at most two explicitly published same-host Sitemap declarations.

    No guesswork, child-index recursion, third-party URLs, or security tests.
    Every result has HTTP status and a bounded, source-specific observation.
    """
    paths = []
    if not initial_sitemap.get("same_host_urls"):
        for path in robots.get("same_host_sitemaps", []):
            if (isinstance(path, str)
                    and path not in ("/", "/sitemap.xml")
                    and path not in paths
                    and _safe_same_host_path(
                        path, f"https://{hostname}/robots.txt", hostname) == path):
                paths.append(path)
    observed = []
    urls = []
    for path in paths[:min(2, max(0, request_budget))]:
        response, _, body = _fetch(hostname, ip, path, secure=True,
                                   timeout=timeout, max_bytes=MAX_SITEMAP_BYTES)
        parsed = _sitemap(response, body, hostname)
        observed.append({
            "path": path,
            "status": parsed.get("status"),
            "http_status_code": parsed.get("http_status_code"),
            "document_kind": parsed.get("document_kind"),
            "body_truncated": parsed.get("body_truncated", False),
            "discovered_page_urls": parsed.get("url_count", 0),
            "child_sitemap_paths": parsed.get("child_sitemap_paths", [])[:8],
        })
        for entry in parsed.get("same_host_urls", []):
            if entry not in urls and len(urls) < MAX_LINKS:
                urls.append(entry)
    return {
        "status": "collected" if observed else "not_attempted",
        "requests_used": len(observed), "observations": observed,
        "same_host_urls": urls, "discovery_cap": 2,
        "source": "same-host Sitemap entries observed in robots.txt only",
    }


def _legal_pages(html: dict) -> dict:
    candidates = [{"url": row["url"], "text": row.get("text", "")[:120]} for row in html.get("resources", {}).get("links", []) if LEGAL_WORDS.search(row.get("url", "") + " " + row.get("text", ""))][:20]
    return {"status": "collected" if html.get("status") == "collected" else "not_attempted", "candidates": candidates, "source": "observed root/crawled public links only"}


def _public_hints(http: dict, html: dict, dns: dict) -> dict:
    """Derive bounded non-authoritative technology/policy clues from observed public data."""
    if all(source.get("status") not in {"collected", "partial"} for source in (http, html, dns)):
        return {"status": "not_attempted", "reason": "No usable public source", "technology": {}, "links": {}}
    headers = http.get("response_headers", {})
    banner = " ".join(str(headers.get(key) or "") for key in ("server", "x-powered-by"))[:250]
    resource_lists = html.get("resources", {})
    asset_urls = [row.get("url", "") for kind in ("scripts", "stylesheets")
                  for row in resource_lists.get(kind, [])][:MAX_LINKS]
    signatures = []
    plugins = []
    versions = []
    for url in asset_urls:
        path = urlsplit(url).path.lower()
        for marker in ("wp-content", "wp-includes", "drupal", "joomla", "typo3", "shopify"):
            if marker in path and marker not in signatures:
                signatures.append(marker)
        match = re.search(r"/(?:wp-content/plugins|modules)/([a-z0-9_.-]+)/", path)
        if match and match.group(1) not in plugins:
            plugins.append(match.group(1))
        version = re.search(
            r"(?:^|/)([a-z][a-z0-9_.-]*?)[.-]v?(\d+\.\d+(?:\.\d+)?)\.(?:min\.)?(?:js|css)$",
            path,
        )
        if version:
            versions.append({"asset": url, "filename_version_hint": version.group(2)})
    generator = html.get("generator_hint")
    if generator:
        signatures.append(str(generator)[:120])
    known_runtime = re.findall(r"(?i)(?:php|asp\.net|express|nginx|apache|iis|node\.js)[/ ]?\d[\w.\-]*", banner)
    known_os = re.findall(r"(?i)(?:ubuntu|debian|windows|freebsd|centos|almalinux)[/ ]?\d[\w.\-]*", banner)
    ns = dns.get("records", {}).get("NS", {}).get("values", [])
    edge_text = " ".join([banner, *[str(n) for n in ns]]).lower()
    provider_hints = [provider for provider in ("cloudflare", "akamai", "fastly", "imperva", "cloudfront", "azurefd", "edgekey")
                      if provider in edge_text]
    link_patterns = {
        "privacy": r"privacy|data.protection|cookies?|gdpr|個人情報|プライバシー",
        "supplier": r"subprocessor|third.party|supplier|vendor|委託先|サプライヤー|調達",
        "status": r"status|uptime|service.health|障害情報|稼働状況",
        "advisories": r"security.advis|vulnerabilit|psirt|security.bulletin|脆弱性|セキュリティ.{0,20}お知らせ",
        "source_repo": r"github\.com|gitlab\.com|source.code|open.source|オープンソース",
        "releases": r"release.notes|changelog|migration|end.of.life|upgrade|リリース|更新履歴",
        "audits": r"audit|soc.?2|iso.?27001|penetration.test|assurance|第三者評価|外部認証|監査",
    }
    categorized: dict[str, list[str]] = {key: [] for key in link_patterns}
    for row in resource_lists.get("links", [])[:MAX_LINKS]:
        url = row.get("url", "")
        joined = (url + " " + str(row.get("text", ""))).lower()
        for category, pattern in link_patterns.items():
            if re.search(pattern, joined) and url not in categorized[category] and len(categorized[category]) < 12:
                categorized[category].append(url)
    sri = [row["url"] for kind in ("scripts", "stylesheets")
           for row in resource_lists.get(kind, []) if row.get("integrity_present")][:MAX_LINKS]
    return {
        "status": "collected",
        "technology": {
            "runtime_hints": known_runtime[:12], "os_hints": known_os[:12],
            "cms_signatures": signatures[:12], "plugin_path_hints": plugins[:15],
            "library_filename_versions": versions[:15], "generator_hint": generator,
        },
        "edge": {"provider_indicators": provider_hints},
        "frontend": {"sri_references": sri},
        "links": categorized,
        "limit": "Public banners, filenames and links are weak indicators; no installed components, governance or security result is established",
    }


def _crawl(hostname: str, ip: str, root_html: dict, sitemap: dict, *, pages: int, timeout: float, request_budget: int) -> dict:
    if pages == 0: return {"status": "not_attempted", "reason": "Opt-in crawl disabled", "pages": []}
    paths = []
    for row in root_html.get("resources", {}).get("links", []):
        path = _safe_same_host_path(row["url"], f"https://{hostname}/", hostname)
        if path and path != "/" and path not in paths: paths.append(path)
    for path in sitemap.get("same_host_urls", []):
        if path not in paths: paths.append(path)
    output = []
    resources = {key: [] for key in ("scripts", "stylesheets", "iframes", "links", "forms")}
    seen_urls = {key: set() for key in resources}
    generator_hint = None
    header_observations: dict[str, list[dict]] = {}
    for path in paths[:min(pages, request_budget)]:
        meta, _, body = _fetch(hostname, ip, path, secure=True, timeout=timeout, max_bytes=MAX_HTML_BYTES)
        page = {"path": path, "http_status_code": meta.get("http_status_code"), "response_headers": meta.get("response_headers"), "bytes_read": meta.get("bytes_read"), "body_truncated": meta.get("body_truncated"), "status": meta["status"]}
        parsed = _parse_html(meta, body, hostname, f"https://{hostname}{path}")
        if parsed.get("status") == "collected":
            page["resource_counts"] = {k: len(v) for k, v in parsed["resources"].items()}
            generator_hint = generator_hint or parsed.get("generator_hint")
            for kind, candidates in parsed["resources"].items():
                for candidate in candidates:
                    url = candidate.get("url")
                    if (url and url not in seen_urls[kind]
                            and len(resources[kind]) < MAX_LINKS):
                        resources[kind].append(candidate)
                        seen_urls[kind].add(url)
        if meta.get("status") == "collected" and meta.get("http_status_code") is not None:
            for name, value in (meta.get("response_headers") or {}).items():
                if name in HTTP_HEADERS:
                    header_observations.setdefault(name, []).append({
                        "path": path, "value": value
                    })
        output.append(page)
    if not output:
        return {"status": "not_attempted", "reason": "No eligible public pages or request budget",
                "requested_page_cap": pages, "pages": [], "same_host_https_only": True,
                "forms_submitted": False}
    derived_html = {"status": "collected", "resources": resources,
                    "generator_hint": generator_hint}
    hints = _public_hints({"status": "collected", "response_headers": {}},
                          derived_html, {"status": "not_attempted", "records": {}})
    hostnames = sorted({
        urlsplit(item["url"]).hostname
        for rows in resources.values() for item in rows
        if urlsplit(item["url"]).hostname != hostname
    })
    referenced_http = sorted({
        item["url"] for rows in resources.values() for item in rows
        if item["url"].startswith("http://")
    })
    succeeded = sum(page["status"] == "collected" for page in output)
    state = ("collected" if succeeded == len(output) else
             "partial" if succeeded else "error")
    return {"status": state, "requested_page_cap": pages,
            "pages": output, "header_observations": header_observations,
            "public_hints": hints, "external_hostnames": hostnames[:MAX_LINKS],
            "referenced_http_urls": referenced_http[:MAX_LINKS],
            "discovered_resource_counts": {
                kind: len(rows) for kind, rows in resources.items()},
            "same_host_https_only": True, "forms_submitted": False,
            "public_hints_only_from_fetched_pages": True}


def _artifacts(hostname: str, ip: str, html: dict, *, enabled: bool, byte_cap: int, timeout: float, request_budget: int) -> dict:
    if not enabled: return {"status": "not_attempted", "reason": "Opt-in static artifact acquisition disabled", "items": []}
    urls = [(row["url"], kind) for kind in ("scripts", "stylesheets")
            for row in html.get("resources", {}).get(kind, [])]
    items = []
    for url, kind in urls:
        path = _safe_same_host_path(url, f"https://{hostname}/", hostname)
        if not path or len(items) >= min(MAX_ASSETS, request_budget): continue
        meta, _, body = _fetch(hostname, ip, path, secure=True, timeout=timeout, max_bytes=byte_cap)
        items.append({"path": path, "resource_kind": kind, "status": meta["status"],
                      "http_status_code": meta.get("http_status_code"),
                      "content_type": (meta.get("response_headers") or {}).get("content-type"),
                      "bytes_read": meta.get("bytes_read"),
                      "body_truncated": meta.get("body_truncated"),
                      "sha256": hashlib.sha256(body).hexdigest()
                      if meta["status"] == "collected" and body else None,
                      "body_stored": False})
    if not items:
        return {"status": "not_attempted", "reason": "No eligible static resources or request budget",
                "byte_cap_per_item": byte_cap, "items": [],
                "same_host_https_only": True, "source_text_stored": False}
    succeeded = sum(item["status"] == "collected" for item in items)
    state = ("collected" if succeeded == len(items) else
             "partial" if succeeded else "error")
    return {"status": state, "byte_cap_per_item": byte_cap, "items": items,
            "same_host_https_only": True, "source_text_stored": False}


def _collect_https_canonical(hostname: str, root: dict, timeout: float) -> dict:
    """Opt-in: one exact HTTPS www/non-www redirect, with no recursive redirects."""
    if root.get("status") != "collected" or root.get("http_status_code") not in {301, 302, 307, 308}:
        return {"status": "not_attempted", "reason": "Entry HTTPS response is not a redirect", "requests_used": 0}
    location = (root.get("response_headers") or {}).get("location")
    if not location:
        return {"status": "not_attempted", "reason": "No usable public Location header", "requests_used": 0}
    if root.get("response_headers", {}).get("location_had_query_or_fragment"):
        return {"status": "not_attempted", "reason": "Canonical destination had redacted URL parameters", "requests_used": 0}
    try:
        url = urlsplit(location)
        next_host = normalize_target(url.hostname or "")
        safe = (url.scheme == "https" and url.port in (None, 443)
                and not url.username and not url.password and not url.query and not url.fragment
                and url.path in ("", "/") and next_host != hostname
                and _same_registrable_domain(hostname, next_host))
    except (PublicTargetError, ValueError):
        safe = False
    if not safe:
        return {"status": "not_attempted", "reason": "Redirect is not exact canonical HTTPS root", "requests_used": 0}
    try:
        ips = resolve_public_ips(next_host)
    except PublicTargetError as exc:
        return {"status": "error", "error_class": type(exc).__name__, "reason": "Canonical target DNS rejected", "requests_used": 0}
    ip = ips[0]
    meta, tls, body = _fetch(next_host, ip, "/", secure=True, timeout=timeout, max_bytes=MAX_HTML_BYTES)
    # The redirected host has been explicitly selected; only four fixed GETs.
    if meta.get("status") != "collected":
        return {"status": "error", "hostname": next_host, "http": meta, "requests_used": 1}
    html = _parse_html(meta, body, next_host)
    sec_meta, _, sec_body = _fetch(next_host, ip, "/.well-known/security.txt", secure=True,
                                   timeout=timeout, max_bytes=MAX_TEXT_BYTES)
    robots_meta, _, robots_body = _fetch(next_host, ip, "/robots.txt", secure=True,
                                         timeout=timeout, max_bytes=MAX_TEXT_BYTES)
    sitemap_meta, _, sitemap_body = _fetch(next_host, ip, "/sitemap.xml", secure=True,
                                           timeout=timeout, max_bytes=MAX_SITEMAP_BYTES)
    return {
        "status": "collected", "hostname": next_host, "resolved_public_ips": ips,
        "redirect_source_hostname": hostname, "redirects_followed": 1, "requests_used": 4,
        "http": meta, "tls": tls or {"status": "error", "reason": "No canonical TLS details"},
        "html": html, "security_txt": _security_txt(sec_meta, sec_body, next_host),
        "robots_txt": _robots(robots_meta, robots_body, next_host),
        "sitemap": _sitemap(sitemap_meta, sitemap_body, next_host),
        "legal_pages": _legal_pages(html),
        "public_hints": _public_hints(meta, html, {"status": "not_attempted", "records": {}}),
        "raw_bodies_stored": False,
        "limitation": "One explicitly permitted www/non-www canonical HTTPS root only; no other redirects followed",
    }


def build_report(hostname: str, ips: list[str], observations: dict, *, collected_at: str | None = None) -> dict:
    mapping = load_mapping(); controls = project_controls(mapping, observations)
    canonical = observations.get("canonical", {})
    root = observations.get("http", {})
    plain = observations.get("http_redirect", {})
    preflight = observations.get("scan_precondition", {})
    if preflight.get("status") == "error":
        root_outcome = "dns_unavailable"
    elif root.get("status") == "collected":
        root_outcome = "https_response_observed"
    elif plain.get("status") == "collected":
        root_outcome = "http_response_observed_https_unavailable"
    else:
        root_outcome = "no_http_response"
    return {"schema_version": "r4-public-1.0", "report_kind": "external_black_box_information_gathering_not_security_assessment",
             "collection_outcome": {
                 "state": root_outcome,
                 "https_http_status_code": root.get("http_status_code"),
                 "plain_http_status_code": plain.get("http_status_code"),
                 "is_security_verdict": False,
             },
            "collected_at_utc": collected_at or dt.datetime.now(dt.timezone.utc).isoformat(),
             "target": {"hostname": hostname, "resolved_public_addresses": ips,
                        "canonical_observed_hostname": canonical.get("hostname") if canonical.get("status") == "collected" else None},
            "safety": {"host_explicitly_authorized": True, "no_form_submissions": True, "no_fuzzing": True, "no_port_scan": True, "no_external_page_link_following": True, "no_security_pass_fail": True, "raw_bodies_stored": False},
            "collectors": observations, "controls": controls, "summary": summarize(mapping, controls, observations)}


def collect_public(hostname: str, *, include_http_redirect: bool = False, timeout: float = TIMEOUT,
                   crawl_pages: int = 0, collect_static_assets: bool = False, asset_bytes: int = MAX_ASSET_BYTES,
                    allow_same_registrable_redirect: bool = False,
                    follow_https_canonical: bool = False,
                    public_intel: bool = False, public_indexes: bool = False,
                    threat_feed_file=None, threat_feed_category: str = "unspecified",
                    probe_plan_file=None) -> dict:
    """Collect a capped public observation set. All network entry points are fixed/validated."""
    normalized = normalize_target(hostname)
    if not 0.5 <= timeout <= 20: raise ValueError("Timeout must be between 0.5 and 20 seconds")
    if not 0 <= crawl_pages <= MAX_CRAWL_PAGES: raise ValueError(f"crawl_pages must be 0..{MAX_CRAWL_PAGES}")
    if not 1024 <= asset_bytes <= MAX_ASSET_BYTES: raise ValueError(f"asset_bytes must be 1024..{MAX_ASSET_BYTES}")
    from pathlib import Path
    from .intelligence import collect_intel
    from .external_sources import collect_public_indexes
    from .profiles import load_plan, run_probes
    from .mapping import ROOT
    private_dir = (ROOT / "results").resolve()
    if threat_feed_file is not None:
        threat_feed_file = Path(threat_feed_file).expanduser().resolve()
        if not threat_feed_file.is_relative_to(private_dir):
            raise ValueError("Threat feed must be under private results/ directory")
    checks = load_plan(Path(probe_plan_file), normalized, private_dir) if probe_plan_file else []
    try:
        ips = resolve_public_ips(normalized)
    except PublicTargetError as exc:
        # Unresolvable public hostnames are a factual outcome, not a failed
        # reporting pipeline. DNS answers pointing to non-public IPs remain
        # blocked rather than contacted or treated as ordinary scan results.
        if not (str(exc).startswith("Cannot resolve target:")
                or str(exc) == "No DNS addresses returned"):
            raise
        observations = {
            "scan_precondition": {
                "status": "error", "reason": "public_dns_resolution_unavailable",
                "error_class": "DNSResolutionError",
            },
            "dns": {
                "status": "error", "reason": "public_dns_resolution_unavailable",
                "addresses": {"A": [], "AAAA": []}, "records": {},
            },
            "http": {"status": "error", "reason": "public_dns_resolution_unavailable"},
            "tls": {"status": "not_attempted", "reason": "no_public_target_address"},
            "canonical": {"status": "not_attempted", "reason": "no_public_target_address"},
            "http_redirect": {"status": "not_attempted", "reason": "no_public_target_address"},
            "authorized_probes": {"status": "not_attempted", "by_control": {}},
            "request_budget": {
                "status": "collected", "max_requests": MAX_REQUESTS,
                "requests_used": 0, "timeout_per_request_seconds": timeout,
                "third_party_intel_requests_max": 0,
            },
        }
        observations["public_indexes"] = collect_public_indexes(
            normalized, timeout, enabled=False
        )
        return build_report(normalized, [], observations)
    ip = ips[0]
    root, tls, body = _fetch(normalized, ip, "/", secure=True, timeout=timeout, max_bytes=MAX_HTML_BYTES)
    security_meta, _, security_body = _fetch(normalized, ip, "/.well-known/security.txt", secure=True, timeout=timeout, max_bytes=MAX_TEXT_BYTES)
    robots_meta, _, robots_body = _fetch(normalized, ip, "/robots.txt", secure=True, timeout=timeout, max_bytes=MAX_TEXT_BYTES)
    sitemap_meta, _, sitemap_body = _fetch(normalized, ip, "/sitemap.xml", secure=True, timeout=timeout, max_bytes=MAX_SITEMAP_BYTES)
    html = _parse_html(root, body, normalized); robots = _robots(robots_meta, robots_body, normalized); sitemap = _sitemap(sitemap_meta, sitemap_body, normalized)
    dns = _dns_details(normalized, ips, timeout)
    observations = {"dns": dns, "rdap": _rdap_details(normalized, timeout), "tls": tls or {"status": "error", "reason": "HTTPS TLS handshake unavailable"}, "http": root, "html": html, "security_txt": _security_txt(security_meta, security_body, normalized), "robots_txt": robots, "sitemap": sitemap, "legal_pages": _legal_pages(html), "public_hints": _public_hints(root, html, dns), "http_redirect": {"status": "not_attempted", "reason": "Optional port-80 root GET disabled"}}
    observations.update(collect_intel(normalized, timeout=timeout, enabled=public_intel,
                                      feed_file=threat_feed_file,
                                      feed_category=threat_feed_category))
    observations["public_indexes"] = collect_public_indexes(
        normalized, timeout, enabled=public_indexes
    )
    used = 4
    extra_sitemaps = _discover_robots_sitemaps(
        normalized, ip, robots, sitemap, timeout=timeout,
        request_budget=MAX_REQUESTS - used,
    )
    observations["sitemap"]["robots_declared_discovery"] = extra_sitemaps
    for public_path in extra_sitemaps["same_host_urls"]:
        if (public_path not in observations["sitemap"].get("same_host_urls", [])
                and len(observations["sitemap"].get("same_host_urls", [])) < MAX_LINKS):
            observations["sitemap"].setdefault("same_host_urls", []).append(public_path)
    used += extra_sitemaps["requests_used"]
    observations["canonical"] = (
        _collect_https_canonical(normalized, root, timeout)
        if follow_https_canonical else
        {"status": "not_attempted", "reason": "Opt-in canonical HTTPS collection disabled", "requests_used": 0}
    )
    used += observations["canonical"].get("requests_used", 0)
    if include_http_redirect:
        redirect, _, _ = _fetch(normalized, ip, "/", secure=False, timeout=timeout, max_bytes=0); used += 1
        observations["http_redirect"] = {
            "status": redirect["status"],
            "http_status_code": redirect.get("http_status_code"),
            "location": (redirect.get("response_headers") or {}).get("location"),
            "location_had_query_or_fragment": bool(
                (redirect.get("response_headers") or {}).get("location_had_query_or_fragment")
            ),
            "ip_connected": ip,
            "redirects_followed": False,
            "error_class": redirect.get("error_class"),
        }
        location = observations["http_redirect"]["location"]
        if (allow_same_registrable_redirect and location
                and not (redirect.get("response_headers") or {}).get("location_had_query_or_fragment")):
            try:
                parsed = urlsplit(location)
                checked_host = normalize_target(parsed.hostname or "")
                permitted = (parsed.scheme == "https" and parsed.port in (None, 443)
                             and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
                             and not parsed.username and not parsed.password
                             and _same_registrable_domain(normalized, checked_host))
            except (ValueError, PublicTargetError):
                permitted = False
            if permitted and used < MAX_REQUESTS:
                try:
                    redirect_ips = resolve_public_ips(checked_host)
                    meta, _, _ = _fetch(checked_host, redirect_ips[0], "/", secure=True, timeout=timeout, max_bytes=0); used += 1
                    observations["http_redirect"]["same_registrable_redirect_observation"] = {"status": meta["status"], "hostname": checked_host, "path": "/", "ip_connected": redirect_ips[0], "redirects_followed": False}
                except PublicTargetError as exc: observations["http_redirect"]["same_registrable_redirect_observation"] = {"status": "error", "error_class": type(exc).__name__}
    remaining = MAX_REQUESTS - used
    active_host, active_ip, active_html, active_sitemap = normalized, ip, html, sitemap
    if observations["canonical"].get("status") == "collected":
        active_host = observations["canonical"]["hostname"]
        active_ip = observations["canonical"]["resolved_public_ips"][0]
        active_html = observations["canonical"]["html"]
        active_sitemap = observations["canonical"]["sitemap"]
    observations["crawl"] = _crawl(active_host, active_ip, active_html, active_sitemap, pages=crawl_pages, timeout=timeout, request_budget=remaining); used += len(observations["crawl"].get("pages", []))
    observations["crawl"]["hostname"] = active_host
    observations["artifacts"] = _artifacts(active_host, active_ip, active_html, enabled=collect_static_assets, byte_cap=asset_bytes, timeout=timeout, request_budget=MAX_REQUESTS - used)
    observations["artifacts"]["hostname"] = active_host
    used += len(observations["artifacts"].get("items", []))
    observations["authorized_probes"] = run_probes(normalized, ip, checks, timeout, max(0, MAX_REQUESTS - used))
    used += observations["authorized_probes"].get("requests_used", 0)
    observations["request_budget"] = {"status": "collected", "max_requests": MAX_REQUESTS,
                                      "requests_used": used,
                                      "timeout_per_request_seconds": timeout,
                                      "third_party_intel_requests_max": 3}
    return build_report(normalized, ips, observations)


def report_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
