"""Bounded, publicly observable HTTP/TLS/DNS metadata for an explicitly authorized host.

No crawling, authentication, port scanning, arbitrary paths, intrusive probes,
automatic redirects, exploitation, load testing, or outbound URL following.
"""

from __future__ import annotations

import datetime as dt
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
MAX_SECURITY_TXT_BYTES = 16 * 1024
MAX_LINKS = 80
HTTP_HEADERS = {
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-methods", "cache-control", "pragma", "expires",
    "content-type", "server", "x-powered-by",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "location",
}
DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
EXCLUDED_SUFFIXES = (".local", ".localhost", ".internal", ".invalid", ".test", ".example")


class PublicTargetError(ValueError):
    """Refused target: not explicitly a safe public hostname."""


def normalize_target(text: str) -> str:
    """Accept a bare hostname or root https://hostname with no custom port/path."""
    if not isinstance(text, str) or not text.strip():
        raise PublicTargetError("Expected a public hostname")
    text = text.strip()
    if "://" in text:
        parsed = urlsplit(text)
        if (parsed.scheme.lower() != "https" or parsed.username or parsed.password
                or parsed.port not in (None, 443) or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment):
            raise PublicTargetError("Only root https://hostname without credentials/query/port is supported")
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
    if (len(hostname) > 253 or len(hostname.split(".")) < 2
            or any(len(s) > 63 or not DOMAIN_LABEL.fullmatch(s) for s in hostname.split("."))
            or hostname in ("localhost", "localhost.localdomain")
            or hostname.endswith(EXCLUDED_SUFFIXES)):
        raise PublicTargetError("Target must be a valid externally resolvable public domain")
    return hostname


def resolve_public_ips(hostname: str) -> list[str]:
    """Resolve once, pin IP for HTTP/TLS, and reject ANY non-global answer."""
    try:
        answers = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PublicTargetError(f"Cannot resolve target: {type(exc).__name__}") from exc
    seen = sorted({v[4][0].split("%")[0] for v in answers})
    if not seen:
        raise PublicTargetError("No DNS addresses returned")
    addresses = [ipaddress.ip_address(s) for s in seen]
    if not all(addr.is_global for addr in addresses):
        raise PublicTargetError("Refusing DNS target with private, loopback or reserved address")
    return [str(s) for s in sorted(addresses, key=lambda v: (v.version != 4, int(v)))]


def _safe_url(value: str, base: str) -> str | None:
    if not isinstance(value, str) or len(value) > 4096:
        return None
    raw = value.strip()
    if not raw or raw.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
        return None
    try:
        parsed = urlsplit(urljoin(base, raw))
    except ValueError:
        return None
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        return None
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return None
    authority = host if port is None else f"{host}:{port}"
    # Never emit query strings or fragments; they often carry private tokens.
    return urlunsplit((parsed.scheme, authority, parsed.path[:500], "", ""))


def _cookies_from_headers(pairs: list[tuple[str, str]]) -> list[dict]:
    cookies = []
    for key, value in pairs:
        if key.lower() != "set-cookie" or len(cookies) >= 32:
            continue
        parts = value.split(";")
        name = parts[0].split("=", 1)[0].strip()
        if not name or len(name) > 100:
            continue
        flags = {item.split("=", 1)[0].strip().lower(): item.split("=", 1)[1].strip() if "=" in item else True
                 for item in parts[1:]}
        cookies.append({
            "name": name,
            "secure": "secure" in flags,
            "http_only": "httponly" in flags,
            "same_site": str(flags.get("samesite", ""))[:24],
            "domain": str(flags.get("domain", ""))[:128],
            "path": str(flags.get("path", ""))[:128],
            "value": "[REDACTED]",
        })
    return cookies


def _safe_headers(pairs: list[tuple[str, str]], hostname: str, scheme: str = "https") -> dict:
    result: dict[str, str | None] = {key: None for key in sorted(HTTP_HEADERS)}
    origin = f"{scheme}://{hostname}/"
    for name, val in pairs:
        key = name.lower().strip()
        if key not in HTTP_HEADERS or result[key] is not None:
            continue
        if key == "location":
            result[key] = _safe_url(val, origin)
        else:
            clean = val.replace("\r", " ").replace("\n", " ")[:2048]
            # CSP nonces are short-lived browser execution secrets. Keep
            # the directive names without retaining token material.
            if key.startswith("content-security-policy"):
                clean = re.sub(r"(?i)nonce-[a-z0-9+/=_-]+", "nonce-[REDACTED]", clean)
                clean = re.sub(r"(?i)(https?://[^\s;?#]+)\?[^\s;]+",
                               r"\1?[QUERY_REDACTED]", clean)
            result[key] = clean
    return result


class ResourceParser(HTMLParser):
    """Extract only linked public resource metadata, not HTML content or forms data."""
    def __init__(self, hostname: str):
        super().__init__(convert_charrefs=True)
        self.origin = f"https://{hostname}/"
        self.hostname = hostname
        self.resources: dict[str, list[dict]] = {
            "scripts": [], "stylesheets": [], "iframes": [], "links": [], "forms": []
        }

    def handle_starttag(self, tag: str, attributes: list[tuple[str, str | None]]):
        attrs = dict(attributes)
        if tag == "script":
            key = "scripts"
            raw = attrs.get("src")
        elif tag == "link" and ("stylesheet" in (attrs.get("rel") or "").lower()):
            key = "stylesheets"
            raw = attrs.get("href")
        elif tag == "iframe":
            key = "iframes"
            raw = attrs.get("src")
        elif tag == "a":
            key = "links"
            raw = attrs.get("href")
        elif tag == "form":
            key = "forms"
            raw = attrs.get("action")
        else:
            return
        dest = _safe_url(raw or "", self.origin)
        if not dest or len(self.resources[key]) >= MAX_LINKS:
            return
        row = {"url": dest}
        if tag in ("script", "link"):
            row["integrity_present"] = bool(attrs.get("integrity"))
        if tag == "form":
            row["method"] = str(attrs.get("method") or "GET").upper()[:10]
        self.resources[key].append(row)

    def facts(self) -> dict:
        origins = sorted({urlsplit(item["url"]).hostname
                          for rows in self.resources.values() for item in rows
                          if urlsplit(item["url"]).hostname != self.hostname})
        insecure = [item["url"] for rows in self.resources.values() for item in rows
                    if item["url"].startswith("http://")]
        return {"resources": self.resources, "external_hostnames": origins[:MAX_LINKS],
                "referenced_http_urls": sorted(set(insecure))[:MAX_LINKS],
                "links_are_not_fetched": True}


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        # Socket connects to the previously validated public IP; SNI and
        # certificate verification still use the requested HTTPS hostname.
        raw = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, ip: str, timeout: float):
        super().__init__(hostname, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)


def _tls_details(sock) -> dict:
    cert = sock.getpeercert()
    return {
        "status": "collected",
        "trust_checked_by": "Python local trust store with hostname verification",
        "negotiated_protocol": sock.version(),
        "negotiated_cipher": (sock.cipher() or [None])[0],
        "certificate": {
            "subject": cert.get("subject", []),
            "issuer": cert.get("issuer", []),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "subject_alt_names": cert.get("subjectAltName", [])[:50],
        },
        "limitation": "One TLS negotiation only; not the complete protocol/cipher set or all endpoints",
    }


def _fetch(hostname: str, ip: str, path: str, *, secure: bool, timeout: float, max_bytes: int) -> tuple[dict, dict | None, bytes]:
    con = (PinnedHTTPSConnection(hostname, ip, timeout) if secure
           else PinnedHTTPConnection(hostname, ip, timeout))
    tls = None
    try:
        con.request("GET", path, headers={
            "User-Agent": "WSB-Public-Observation/0.1 (+https://github.com/Johnny-Kao/website-security-baseline)",
            "Accept-Encoding": "identity", "Accept": "text/html,text/plain;q=0.9,*/*;q=0.5",
            "Connection": "close",
        })
        if secure and con.sock:
            tls = _tls_details(con.sock)
        response = con.getresponse()
        pairs = response.getheaders()
        headers = _safe_headers(pairs, hostname, "https" if secure else "http")
        body = response.read(max_bytes + 1)
        return {
            "status": "collected", "http_status_code": response.status,
            "response_headers": headers,
            "cookie_attributes": _cookies_from_headers(pairs),
            "bytes_read": min(len(body), max_bytes),
            "body_truncated": len(body) > max_bytes,
            "ip_connected": ip,
            "redirects_followed": False,
        }, tls, body[:max_bytes]
    except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        info = {"status": "error", "error_class": type(exc).__name__, "ip_connected": ip}
        if tls is None and secure:
            tls = dict(info)
        return info, tls, b""
    finally:
        con.close()


def _parse_html(meta: dict, body: bytes, hostname: str) -> dict:
    if meta.get("status") != "collected":
        return {"status": "not_attempted", "reason": "HTTPS root response not collected"}
    ct = meta.get("response_headers", {}).get("content-type") or ""
    if "text/html" not in ct.lower():
        return {"status": "not_attempted", "reason": "Root response not declared as HTML"}
    parser = ResourceParser(hostname)
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except (ValueError, RuntimeError) as exc:
        return {"status": "error", "error_class": type(exc).__name__}
    return {"status": "collected", **parser.facts(),
            "limited_to": "Single root HTML response; only references, no downloads or crawling"}


def _security_txt(meta: dict, raw: bytes, hostname: str) -> dict:
    if meta.get("status") != "collected":
        return {"status": "error", "reason": "security.txt fetch failed"}
    result = {"status": "collected", "http_status_code": meta["http_status_code"],
              "found": meta["http_status_code"] == 200,
              "fields": {}, "redirects_followed": False}
    if not result["found"]:
        result["location"] = meta.get("response_headers", {}).get("location")
        return result
    allowed = {"contact", "expires", "canonical", "encryption", "policy"}
    for line in raw.decode("utf-8", errors="replace").splitlines()[:200]:
        key, separator, val = line.partition(":")
        if separator and key.strip().lower() in allowed:
            key = key.strip().lower()
            val = val.strip()[:256]
            if key in {"canonical", "policy", "encryption"}:
                val = _safe_url(val, f"https://{hostname}/") or "[invalid URL]"
            elif key == "contact" and val.lower().startswith(("http://", "https://")):
                val = _safe_url(val, f"https://{hostname}/") or "[invalid URL]"
            result["fields"].setdefault(key, [])
            if len(result["fields"][key]) < 12:
                result["fields"][key].append(val)
    return result


def _dns_details(hostname: str, ips: list[str]) -> dict:
    result = {
        "status": "partial",
        "addresses": {
            "A": [ip for ip in ips if ipaddress.ip_address(ip).version == 4],
            "AAAA": [ip for ip in ips if ipaddress.ip_address(ip).version == 6],
        },
        "records": {},
        "notes": "getaddrinfo may include cached/system-resolver answers; not a zone inventory",
    }
    try:
        import dns.resolver  # type: ignore[import-not-found]
        import dns.exception  # type: ignore[import-not-found]
    except ImportError:
        result["dependency"] = "dnspython absent; extended DNS queries not attempted"
        return result

    for qtype in ("CAA", "NS", "MX", "DS", "DNSKEY"):
        try:
            answers = dns.resolver.resolve(hostname, qtype, lifetime=TIMEOUT)
            strings = [str(rr)[:350] for rr in answers][:30]
            result["records"][qtype] = {"status": "answered", "values": strings}
        except dns.resolver.NoAnswer:
            result["records"][qtype] = {"status": "no_answer", "values": []}
        except dns.resolver.NXDOMAIN:
            result["records"][qtype] = {"status": "nxdomain", "values": []}
        except dns.exception.DNSException as exc:
            result["records"][qtype] = {"status": "error", "error_class": type(exc).__name__}
    result["status"] = "collected" if all(v["status"] in {"answered", "no_answer", "nxdomain"}
                                            for v in result["records"].values()) else "partial"
    return result


def build_report(hostname: str, ips: list[str], observations: dict, *, collected_at: str | None = None) -> dict:
    """Produce a report with 130 explicit collection statuses, never security verdicts."""
    mapping = load_mapping()
    projection = project_controls(mapping, observations)
    return {
        "schema_version": "r4-public-0.1",
        "report_kind": "public_observations_not_security_assessment",
        "collected_at_utc": collected_at or dt.datetime.now(dt.timezone.utc).isoformat(),
        "target": {"hostname": hostname, "resolved_public_addresses": ips},
        "safety": {"host_explicitly_authorized": True, "root_path_only": True,
                   "no_external_link_following": True, "no_port_scan": True,
                   "no_security_pass_fail": True},
        "collectors": observations,
        "controls": projection,
        "summary": summarize(mapping, projection),
    }


def collect_public(hostname: str, *, include_http_redirect: bool = False, timeout: float = TIMEOUT) -> dict:
    normalized = normalize_target(hostname)
    if not 0.5 <= timeout <= 20:
        raise ValueError("Timeout must be between 0.5 and 20 seconds")
    ips = resolve_public_ips(normalized)
    # Explicitly capped: one HTTPS root fetch, one security.txt fetch,
    # optional one plain HTTP root redirect observation; no redirects followed.
    ip = ips[0]
    root, tls, body = _fetch(normalized, ip, "/", secure=True,
                             timeout=timeout, max_bytes=MAX_HTML_BYTES)
    security_meta, _, security_body = _fetch(
        normalized, ip, "/.well-known/security.txt", secure=True,
        timeout=timeout, max_bytes=MAX_SECURITY_TXT_BYTES
    )
    observations = {
        "dns": _dns_details(normalized, ips),
        "tls": tls or {"status": "error", "reason": "HTTPS TLS handshake not available"},
        "http": root,
        "html": _parse_html(root, body, normalized),
        "security_txt": _security_txt(security_meta, security_body, normalized),
        "http_redirect": {"status": "not_attempted", "reason": "Optional port-80 root GET disabled"},
    }
    if include_http_redirect:
        redirects, _, _ = _fetch(normalized, ip, "/", secure=False,
                                 timeout=timeout, max_bytes=0)
        observations["http_redirect"] = {
            "status": redirects["status"],
            "http_status_code": redirects.get("http_status_code"),
            "location": redirects.get("response_headers", {}).get("location"),
            "ip_connected": ip,
            "redirects_followed": False,
            "error_class": redirects.get("error_class"),
        }
    return build_report(normalized, ips, observations)


def report_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
