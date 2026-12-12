"""130-control public-observation mapping.

This module is intentionally a projection layer, not a security evaluator. It
relates a bounded observation to a control only when that observation actually
exists in a report. A missing response header is an observed absence on that
response, never a PASS or FAIL.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {"dns", "rdap", "http", "tls", "http_redirect", "security_txt",
           "robots_txt", "sitemap", "html", "crawl", "artifacts", "legal_pages",
           "public_hints", "ct", "archive", "reputation_feed", "authorized_probes", "canonical"}
CANONICAL_EVIDENCE_SOURCES = {
    "http", "tls", "html", "security_txt", "legal_pages", "public_hints",
}
COVERAGE = {"observable", "indicator", "nonpublic_required"}
EXTERNAL_MODES = {"public_passive", "authorized_probe", "authenticated_blackbox",
                  "external_clue", "owner_required"}

# Report-local JSON pointers, not generic "collector ran" assertions.
EVIDENCE_PATHS = {
    "A01": ["/collectors/dns/addresses", "/collectors/rdap/domain"],
    "A02": ["/collectors/security_txt/fields/contact"],
    "A03": ["/collectors/public_hints/links/supplier"],
    "A05": ["/collectors/ct/matching_names"],
    "A06": ["/collectors/security_txt/fields/contact"],
    "B02": ["/collectors/rdap/events", "/collectors/rdap/registrar"],
    "B03": ["/collectors/dns/records/CNAME", "/collectors/dns/addresses"],
    "B04": ["/collectors/dns/records/DS", "/collectors/dns/records/DNSKEY"],
    "B05": ["/collectors/dns/records/CAA"],
    "B06": ["/collectors/reputation_feed/exact_hostname_matches"],
    "B07": ["/collectors/dns/records/NS", "/collectors/dns/addresses"],
    "C01": ["/collectors/authorized_probes/by_control/C01"],
    "C02": ["/collectors/authorized_probes/by_control/C02"],
    "C03": ["/collectors/authorized_probes/by_control/C03"],
    "C04": ["/collectors/authorized_probes/by_control/C04"],
    "C06": ["/collectors/public_hints/edge/provider_indicators"],
    "C07": ["/collectors/public_hints/edge/provider_indicators"],
    "C08": ["/collectors/dns/addresses"],
    "D01": ["/collectors/http/http_status_code", "/collectors/tls/negotiated_protocol"],
    "D02": ["/collectors/http_redirect/http_status_code", "/collectors/http_redirect/location",
            "/collectors/http_redirect/location_had_query_or_fragment"],
    "D03": ["/collectors/tls/certificate/subject_alt_names", "/collectors/tls/certificate/not_after"],
    "D04": ["/collectors/tls/trust_checked_by"], "D05": ["/collectors/tls/negotiated_protocol"],
    "D06": ["/collectors/tls/negotiated_cipher"],
    "D07": ["/collectors/http/response_headers/strict-transport-security"],
    "D08": ["/collectors/html/referenced_http_urls", "/collectors/crawl/pages"],
    "E01": ["/collectors/http/response_headers/content-security-policy"],
    "E02": ["/collectors/http/response_headers/content-security-policy", "/collectors/http/response_headers/x-frame-options"],
    "E03": ["/collectors/http/response_headers/x-content-type-options"],
    "E04": ["/collectors/http/response_headers/referrer-policy"],
    "E05": ["/collectors/http/response_headers/permissions-policy"],
    "E06": ["/collectors/http/response_headers/access-control-allow-origin", "/collectors/http/response_headers/access-control-allow-credentials"],
    "E07": ["/collectors/http/response_headers/content-type"],
    "E08": ["/collectors/http/response_headers/cache-control", "/collectors/http/response_headers/pragma"],
    "E09": ["/collectors/http/response_headers/server", "/collectors/http/response_headers/x-powered-by"],
    "E10": ["/collectors/http/response_headers/cross-origin-opener-policy", "/collectors/http/response_headers/cross-origin-embedder-policy", "/collectors/http/response_headers/cross-origin-resource-policy"],
    "F06": ["/collectors/http/http_status_code"],
    "F01": ["/collectors/authorized_probes/by_control/F01"],
    "F02": ["/collectors/public_hints/links/source_repo"],
    "F03": ["/collectors/authorized_probes/by_control/F03"],
    "F04": ["/collectors/authorized_probes/by_control/F04"],
    "F05": ["/collectors/authorized_probes/by_control/F05"],
    "F07": ["/collectors/authorized_probes/by_control/F07"],
    "F08": ["/collectors/html/resources/scripts", "/collectors/artifacts/items"],
    "G01": ["/collectors/reputation_feed/malware_matches"],
    "G02": ["/collectors/reputation_feed/phishing_matches"],
    "G03": ["/collectors/html/resources/links"],
    "G04": ["/collectors/html/external_hostnames", "/collectors/artifacts/items"],
    "G05": ["/collectors/archive/captures"],
    "G06": ["/collectors/archive/captures"],
    "G07": ["/collectors/html/resources/iframes", "/collectors/html/resources/scripts"],
    "G08": ["/collectors/public_hints/frontend/sri_references"],
    "H01": ["/collectors/public_hints/technology/os_hints"],
    "H02": ["/collectors/public_hints/technology/runtime_hints"],
    "H03": ["/collectors/public_hints/technology/cms_signatures"],
    "H04": ["/collectors/public_hints/technology/plugin_path_hints"],
    "H05": ["/collectors/public_hints/technology/cms_signatures",
            "/collectors/public_hints/technology/runtime_hints"],
    "I04": ["/collectors/authorized_probes/by_control/I04"],
    "I07": ["/collectors/http/cookie_attributes"], "M03": ["/collectors/tls/negotiated_protocol"],
    "K01": ["/collectors/authorized_probes/by_control/K01"],
    "K02": ["/collectors/authorized_probes/by_control/K02"],
    "K03": ["/collectors/authorized_probes/by_control/K03"],
    "K05": ["/collectors/authorized_probes/by_control/K05"],
    "K07": ["/collectors/authorized_probes/by_control/K07"],
    "K08": ["/collectors/authorized_probes/by_control/K08"],
    "K09": ["/collectors/authorized_probes/by_control/K09"],
    "K10": ["/collectors/authorized_probes/by_control/K10"],
    "L01": ["/collectors/authorized_probes/by_control/L01"],
    "L03": ["/collectors/authorized_probes/by_control/L03"],
    "L05": ["/collectors/authorized_probes/by_control/L05"],
    "M02": ["/collectors/public_hints/links/privacy"],
    "M05": ["/collectors/public_hints/links/privacy"],
    "M06": ["/collectors/legal_pages/candidates"],
    "N01": ["/collectors/public_hints/technology/library_filename_versions"],
    "N02": ["/collectors/public_hints/technology/library_filename_versions"],
    "N03": ["/collectors/public_hints/links/releases"],
    "N04": ["/collectors/html/resources/scripts", "/collectors/html/resources/stylesheets"],
    "N05": ["/collectors/public_hints/links/source_repo"],
    "N07": ["/collectors/public_hints/links/source_repo"],
    "N08": ["/collectors/public_hints/links/source_repo"],
    "O03": ["/collectors/public_hints/links/status"],
    "P06": ["/collectors/public_hints/links/advisories"],
    "P07": ["/collectors/public_hints/links/audits"],
    "P05": ["/collectors/public_hints/links/status"],
    "P08": ["/collectors/security_txt/fields/contact"],
    "P09": ["/collectors/public_hints/links/advisories"],
}
def load_external_plan(root: Path = ROOT) -> dict[str, dict]:
    """Load the 130-ID prospective method catalogue (not scanner results)."""
    plans = {}
    for number, line in enumerate((root / "research/r4-external-test-capability.tsv").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        values = [v.strip() for v in line.split("|")]
        if len(values) != 4 or not all(values):
            raise ValueError(f"R4 external plan line {number}: expected four fields")
        ident, mode, method, limit = values
        if ident in plans or mode not in EXTERNAL_MODES:
            raise ValueError(f"R4 external plan line {number}: repeated ID or unsupported mode")
        plans[ident] = {"external_assessment_mode": mode, "planned_method": method,
                        "evidence_limit": limit}
    return plans


def load_mapping(root: Path = ROOT) -> list[dict]:
    catalog = json.loads((root / "controls/catalog.json").read_text(encoding="utf-8"))
    expected = {r["id"]: r for r in catalog["controls"]}
    plans = load_external_plan(root)
    if set(plans) != set(expected):
        raise ValueError("R4 external plan must cover all 130 controls")
    seen: set[str] = set()
    mapping = []
    for number, line in enumerate((root / "controls/r4-public-coverage.tsv").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        cols = [x.strip() for x in line.split("|")]
        if len(cols) != 4 or not all(cols):
            raise ValueError(f"R4 mapping line {number}: expected four nonempty columns")
        control, coverage, raw_sources, limitation = cols
        sources = [] if raw_sources == "-" else raw_sources.split(",")
        if (control in seen or control not in expected or coverage not in COVERAGE
                or len(sources) != len(set(sources)) or set(sources) - SOURCES
                or ((coverage == "nonpublic_required") != (not sources))):
            raise ValueError(f"R4 mapping line {number}: invalid control/source coverage")
        seen.add(control)
        evidence_paths = EVIDENCE_PATHS.get(control, [f"/collectors/{s}" for s in sources])
        if "canonical" in sources:
            # Every canonical evidence ref has a real nested observation; never
            # reinterpret entry-root response metadata as a canonical page.
            evidence_paths = evidence_paths + [
                p.replace("/collectors/", "/collectors/canonical/", 1)
                for p in evidence_paths
                if any(p.startswith(f"/collectors/{source}/")
                       for source in CANONICAL_EVIDENCE_SOURCES)
            ]
        mapping.append({"id": control, "requirement": expected[control]["requirement"],
                        "priority": expected[control]["priority"], "public_coverage": coverage,
                        "sources": sources, "limitation": limitation,
                        "evidence_paths": evidence_paths,
                        **plans[control]})
    if seen != set(expected) or len(mapping) != catalog["control_count"] == 130:
        raise ValueError(f"R4 mapping incomplete; missing={sorted(set(expected) - seen)}")
    return mapping


def _status(observations: dict, source: str) -> str:
    return observations.get(source, {}).get("status", "not_attempted")


def _pointer_value(document: dict, pointer: str):
    value = document
    for piece in pointer.removeprefix("/").split("/"):
        piece = piece.replace("~1", "/").replace("~0", "~")
        if not isinstance(value, dict) or piece not in value:
            return None, False
        value = value[piece]
    return value, True


def _is_supported_evidence(pointer: str, observations: dict) -> bool:
    item, exists = _pointer_value({"collectors": observations}, pointer)
    if not exists:
        return False
    # An empty root response cookie list does not prove any cookie attributes.
    if pointer.endswith("/cookie_attributes"):
        return isinstance(item, list) and len(item) > 0
    if pointer == "/collectors/artifacts/items":
        return isinstance(item, list) and any(
            isinstance(asset, dict)
            and asset.get("status") == "collected"
            and asset.get("http_status_code") == 200
            and type(asset.get("bytes_read")) is int
            and asset["bytes_read"] > 0
            and isinstance(asset.get("sha256"), str)
            and len(asset["sha256"]) == 64
            for asset in item
        )
    if pointer in {
        "/collectors/reputation_feed/exact_hostname_matches",
        "/collectors/reputation_feed/malware_matches",
        "/collectors/reputation_feed/phishing_matches",
    }:
        return type(item) is int and item > 0
    if "/authorized_probes/by_control/" in pointer:
        return isinstance(item, list) and any(
            isinstance(observation, dict) and observation.get("status") == "collected"
            for observation in item
        )
    # A normalized HTTP header map includes explicit null for absent headers:
    # that is a valid scoped observation, not a security PASS/FAIL.
    if item is None:
        if pointer.startswith("/collectors/http/response_headers/"):
            response = observations.get("http", {})
        elif pointer.startswith("/collectors/canonical/http/response_headers/"):
            response = observations.get("canonical", {}).get("http", {})
        else:
            return False
        return response.get("status") == "collected" and response.get("http_status_code") is not None
    if isinstance(item, dict):
        if "status" in item:
            return item["status"] in {"answered", "no_answer", "nxdomain", "collected", "partial"}
        return bool(item)
    if isinstance(item, (list, str)):
        return bool(item)
    return item is not None


def _evidence_state(row: dict, observations: dict) -> tuple[str, list[str]]:
    mode = row["external_assessment_mode"]
    if mode == "owner_required":
        return "requires_owner", []
    if mode == "authenticated_blackbox":
        return "requires_auth", []
    if not row["sources"]:
        return "not_implemented", []
    attempted = [s for s in row["sources"] if _status(observations, s) in {"collected", "partial"}]
    if not attempted:
        return "no_evidence", []
    pointers = [
        p for p in row["evidence_paths"]
        if any(p.startswith(f"/collectors/{s}/") for s in attempted)
        and _is_supported_evidence(p, observations)
    ]
    if not pointers:
        return "no_evidence", []
    state = "observed" if row["public_coverage"] == "observable" else "hint_only"
    return state, pointers


def project_controls(mapping: list[dict], observations: dict) -> list[dict]:
    result = []
    for row in mapping:
        state, pointers = _evidence_state(row, observations)
        result.append({**row, "evidence_state": state, "evidence_refs": pointers,
                       "source_attempts": {s: _status(observations, s) for s in row["sources"]}})
    return result


def summarize(mapping: list[dict], projections: list[dict], observations: dict) -> dict:
    return {"total_controls": len(projections),
            "public_coverage": dict(sorted(collections.Counter(r["public_coverage"] for r in mapping).items())),
            "planned_modes": dict(sorted(collections.Counter(r["external_assessment_mode"] for r in mapping).items())),
            "evidence_states": dict(sorted(collections.Counter(r["evidence_state"] for r in projections).items())),
            "source_attempts": dict(sorted(collections.Counter(item.get("status", "not_attempted") for item in observations.values()).items())),
            "security_verdicts": "not_computed"}
