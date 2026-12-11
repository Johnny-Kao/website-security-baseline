"""Explicit 130-ID public-only collection matrix and inventory projection."""

from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {"dns", "http", "tls", "http_redirect", "security_txt", "html"}
COVERAGE = {"observable", "indicator", "not_covered_v0_1"}
EXTERNAL_MODES = {
    "public_passive", "authorized_probe", "authenticated_blackbox",
    "external_clue", "owner_required",
}
STATUSES = {"collected", "partial", "not_implemented", "not_attempted", "error"}

# These controls require record types rather than any generic DNS observation.
REQUIRED_DNS_RECORDS = {"B04": ("DS", "DNSKEY"), "B05": ("CAA",)}


def load_external_plan(root: Path = ROOT) -> dict[str, dict]:
    """Research mapping of candidate external methods, not implemented scanners."""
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
        plans[ident] = {
            "external_assessment_mode": mode,
            "proposed_external_method": method,
            "external_evidence_limit": limit,
            "implementation_status": "research_plan_not_implemented",
        }
    return plans


def load_mapping(root: Path = ROOT) -> list[dict]:
    catalog = json.loads((root / "controls/catalog.json").read_text(encoding="utf-8"))
    expected = {r["id"]: r for r in catalog["controls"]}
    proposed = load_external_plan(root)
    if set(proposed) != set(expected):
        raise ValueError("R4 external assessment research must cover all 130 controls")
    seen: set[str] = set()
    mapping = []
    for number, line in enumerate((root / "controls/r4-public-coverage.tsv").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        cols = [x.strip() for x in line.split("|")]
        if len(cols) != 4 or not all(cols):
            raise ValueError(f"R4 mapping line {number}: expected four nonempty columns")
        control, coverage, sources_raw, limitation = cols
        if control in seen or control not in expected or coverage not in COVERAGE:
            raise ValueError(f"R4 line {number}: repeated, unknown, or invalid control")
        sources = [] if sources_raw == "-" else sources_raw.split(",")
        if len(set(sources)) != len(sources) or set(sources) - SOURCES:
            raise ValueError(f"R4 line {number}: unknown/duplicate collector")
        if (coverage == "not_covered_v0_1") != (not sources):
            raise ValueError(f"R4 line {number}: missing v0.1 coverage must have no collector")
        seen.add(control)
        mapping.append({
            "id": control,
            "requirement": expected[control]["requirement"],
            "priority": expected[control]["priority"],
            "public_coverage": coverage,
            "sources": sources,
            "limitation": limitation,
            **proposed[control],
        })
    if seen != set(expected) or len(mapping) != catalog["control_count"] == 130:
        raise ValueError(f"R4 public coverage incomplete; missing={sorted(set(expected)-seen)}")
    return mapping


def _source_status(control_id: str, source: str, observations: dict) -> str:
    item = observations.get(source, {"status": "not_attempted"})
    status = item.get("status", "not_attempted")
    if source == "dns" and control_id in REQUIRED_DNS_RECORDS:
        records = item.get("records", {})
        needs = REQUIRED_DNS_RECORDS[control_id]
        return "collected" if all(records.get(k, {}).get("status") in {"answered", "no_answer", "nxdomain"} for k in needs) else (
            "error" if any(records.get(k, {}).get("status") == "error" for k in needs)
            else "not_attempted"
        )
    return status if status in STATUSES else "error"


def project_controls(mapping: list[dict], observations: dict) -> list[dict]:
    projected = []
    for row in mapping:
        sources = row["sources"]
        if not sources:
            status = "not_implemented"
        else:
            attempts = [_source_status(row["id"], s, observations) for s in sources]
            if all(s == "collected" for s in attempts):
                status = "collected"
            elif any(s in {"collected", "partial"} for s in attempts):
                status = "partial"
            elif any(s == "error" for s in attempts):
                status = "error"
            else:
                status = "not_attempted"
        projected.append({
            **row,
            "collection_status": status,
            "evidence_refs": [s for s in sources if _source_status(row["id"], s, observations) in {"collected", "partial"}],
        })
    return projected


def summarize(mapping: list[dict], projections: list[dict]) -> dict:
    return {
        "public_coverage": dict(sorted(collections.Counter(r["public_coverage"] for r in mapping).items())),
        "proposed_external_modes": dict(sorted(collections.Counter(r["external_assessment_mode"] for r in mapping).items())),
        "collection_status": dict(sorted(collections.Counter(r["collection_status"] for r in projections).items())),
        "total_controls": len(projections),
        "security_verdicts": "not_computed",
    }
