"""Opt-in bounded external observations against owner-declared endpoints.

Profiles are *not* vulnerability exploits. HEAD observes public endpoint metadata,
a harmless marker GET observes input reflection, and TCP connect observes a
specified port. All targets are pre-pinned validated public IPs. No response
body, credentials, secret URLs, or marker contents are persisted.
"""

from __future__ import annotations

import json
import re
import secrets
import socket
from pathlib import Path
from urllib.parse import urlencode

MAX_PROBES = 28
MAX_PORTS = 4
MAX_MARKER_BODY = 8 * 1024
ID_RE = re.compile(r"^[A-Z][0-9]{2}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()+,;=:@/%-]{0,220}$")
PARAM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,30}$")

PROBE_IDS = {
    "C01", "C02", "C03", "C04", "F01", "F03", "F04", "F05", "F07",
    "I04", "K01", "K02", "K03", "K05", "K07", "K08", "K09", "K10",
    "L01", "L03", "L05",
}
PORT_IDS = {"C01", "C02", "C03"}
MARKER_IDS = {"K01", "K02", "K03", "K05", "K07", "K08", "K09", "K10", "L03"}


def _safe_path(path: str) -> str:
    # HTTP path input is syntactically restricted; no traversal, queries, or
    # percent encoding to bypass scope and no ambiguous // net-path form.
    if (not isinstance(path, str) or not PATH_RE.fullmatch(path)
            or path.startswith("//") or "%" in path or "?" in path or "#" in path
            or any(segment in (".", "..") for segment in path.split("/"))):
        raise ValueError("Profile path must be a simple absolute public path without query or encoded traversal")
    return path


def load_plan(path: Path, expected_host: str, results_dir: Path) -> list[dict]:
    path = path.expanduser().resolve()
    if not path.is_relative_to(results_dir.resolve()):
        raise ValueError("Probe plan must remain under gitignored results/")
    if not path.is_file() or path.stat().st_size > 32 * 1024:
        raise ValueError("Probe plan missing or larger than 32 KiB")
    plan = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(plan, dict) or plan.get("schema_version") != "r4-probe-plan-1" or plan.get("target") != expected_host:
        raise ValueError("Probe plan schema/target does not match host")
    checks = plan.get("checks")
    if not isinstance(checks, list) or len(checks) > MAX_PROBES:
        raise ValueError(f"Probe plan must contain a list of at most {MAX_PROBES} checks")
    prepared = []
    seen = set()
    port_count = 0
    for row in checks:
        if not isinstance(row, dict) or set(row) - {"id", "kind", "path", "parameter", "port"}:
            raise ValueError("Unexpected probe plan structure")
        ident, kind = row.get("id"), row.get("kind")
        if ident not in PROBE_IDS or kind not in ("head", "marker", "tcp"):
            raise ValueError("Only documented unauthenticated evidence probes can execute")
        if (ident, kind, row.get("path"), row.get("port")) in seen:
            raise ValueError("Duplicate probe operation")
        seen.add((ident, kind, row.get("path"), row.get("port")))
        if kind == "tcp":
            port_count += 1
            port = row.get("port")
            if ident not in PORT_IDS or type(port) is not int or not 1 <= port <= 65535 or port_count > MAX_PORTS:
                raise ValueError("TCP probes require a declared C01/C02/C03 ID and at most 4 explicit ports")
            if "path" in row or "parameter" in row:
                raise ValueError("TCP probe cannot have URL fields")
            prepared.append({"id": ident, "kind": "tcp", "port": port})
        else:
            path_value = _safe_path(row.get("path"))
            if "port" in row:
                raise ValueError("HTTP probes cannot specify custom ports")
            if kind == "marker":
                if ident not in MARKER_IDS or not isinstance(row.get("parameter"), str) or not PARAM_RE.fullmatch(row["parameter"]):
                    raise ValueError("A marker requires an approved ID and simple explicit parameter")
                prepared.append({"id": ident, "kind": "marker", "path": path_value,
                                 "parameter": row["parameter"]})
            else:
                if "parameter" in row:
                    raise ValueError("HEAD probe cannot send query parameters")
                prepared.append({"id": ident, "kind": "head", "path": path_value})
    return prepared


def _head(hostname: str, address: str, path: str, timeout: float) -> dict:
    from .public import PinnedHTTPSConnection, _safe_headers
    import http.client
    import ssl

    connection = PinnedHTTPSConnection(hostname, address, timeout)
    try:
        connection.request("HEAD", path, headers={
            "User-Agent": "WSB-Public-Observation/1.0",
            "Accept": "*/*", "Connection": "close"
        })
        response = connection.getresponse()
        return {
            "status": "collected", "http_status_code": response.status, "method": "HEAD",
            "headers": _safe_headers(response.getheaders(), hostname),
            "body_stored": False, "redirects_followed": False
        }
    except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        return {"status": "error", "error_class": type(exc).__name__}
    finally:
        connection.close()


def _marker(hostname: str, address: str, path: str, param: str, timeout: float) -> dict:
    from .public import _fetch

    marker = "wsbprobe" + secrets.token_hex(6)
    query = urlencode({param: marker})
    meta, _, body = _fetch(hostname, address, path + "?" + query,
                           secure=True, timeout=timeout, max_bytes=MAX_MARKER_BODY,
                           accept="text/html,application/json;q=0.8,*/*;q=0.3")
    if meta.get("status") != "collected":
        return {"status": "error", "error_class": meta.get("error_class", "request_failed")}
    # Never log the nonce or raw data; reflected input is not proof of XSS/SQLi.
    return {
        "status": "collected", "http_status_code": meta.get("http_status_code"),
        "method": "GET", "marker_reflected": marker.encode() in body,
        "response_bytes_sampled": len(body), "body_stored": False,
        "redirects_followed": False,
        "limitation": "Harmless marker reflection is not an injection/vulnerability verdict",
    }


def _tcp(address: str, port: int, timeout: float) -> dict:
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return {"status": "collected", "tcp_connected": True, "port": port}
    except (OSError, TimeoutError) as exc:
        # A failed TCP connect is a network observation but does not prove an
        # asset has no service (filters and geoblocking vary).
        return {"status": "collected", "tcp_connected": False, "port": port,
                "network_error_class": type(exc).__name__}


def run_probes(hostname: str, pinned_ip: str, checks: list[dict], timeout: float,
               budget: int) -> dict:
    if not checks:
        return {"status": "not_attempted", "by_control": {}, "requests_used": 0,
                "reason": "No operator-declared probe checks"}
    grouped: dict[str, list[dict]] = {}
    used = 0
    for check in checks[:max(0, budget)]:
        ident, kind = check["id"], check["kind"]
        if kind == "head":
            evidence = _head(hostname, pinned_ip, check["path"], timeout)
        elif kind == "marker":
            evidence = _marker(hostname, pinned_ip, check["path"], check["parameter"], timeout)
        else:
            evidence = _tcp(pinned_ip, check["port"], timeout)
        used += 1
        if kind in {"head", "marker"}:
            evidence["path"] = check["path"]
        if kind == "marker":
            evidence["parameter_name"] = check["parameter"]
        grouped.setdefault(ident, []).append(evidence)
    return {
        "status": "collected", "by_control": grouped, "requests_used": used,
        "total_checks_requested": len(checks), "not_executed_budget": max(0, len(checks) - used),
        "per_check_methods": "HEAD, harmless marker GET, explicit TCP connect",
        "no_exploit_payloads": True, "forms_submitted": False,
        "limitation": "Results are scoped external observations, not the underlying control being verified",
    }
