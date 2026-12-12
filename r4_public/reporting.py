"""Human-readable, evidence-backed CSV export of all 130 collection results.

This is a data inventory, not a compliance or security assessment. CSV is
written under gitignored results/ alongside the original full JSON.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

COLUMNS = (
    "control_id",
    "requirement",
    "external_scope",
    "collection_attempted",
    "active_probe_attempted",
    "evidence_state",
    "evidence_gap_reason",
    "public_coverage",
    "observations",
    "evidence_refs",
    "source_attempts",
    "collection_limitation",
    "proposed_method",
)
MAX_EVIDENCE_PREVIEW = 1200
MAX_FIELD_PREVIEW = 260


def resolve_pointer(report: dict, path: str) -> tuple[bool, Any]:
    """Resolve exact report-local JSON pointers without treating null as missing."""
    if not isinstance(path, str) or not path.startswith("/collectors/"):
        return False, None
    current: Any = report
    for token in path.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or token not in current:
            return False, None
        current = current[token]
    return True, current


def _format_value(value: Any) -> str:
    if value is None:
        return "(explicitly absent on this HTTP response)"
    if isinstance(value, list):
        if not value:
            return "[]"
        return json.dumps(value[:4], ensure_ascii=False, separators=(",", ":"))[:MAX_FIELD_PREVIEW] + (
            f" ... [{len(value)} total]" if len(value) > 4 else ""
        )
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:MAX_FIELD_PREVIEW]
    return str(value).replace("\n", " ").replace("\r", " ")[:MAX_FIELD_PREVIEW]


def _csv_safe(value: Any) -> str:
    # Prevent spreadsheet formula execution when opening data in Excel or Sheets.
    text = str(value or "").replace("\x00", "").replace("\r", " ").replace("\n", " ")
    if text.lstrip().startswith(("=", "+", "-", "@", "\t")):
        return "'" + text
    return text


def export_csv(report: dict, *, external_only: bool = False) -> str:
    if report.get("summary", {}).get("total_controls") != 130 or len(report.get("controls", [])) != 130:
        raise ValueError("R4 CSV requires an exact 130-control report")
    controls = ([item for item in report["controls"] if item.get("external_scope")]
                if external_only else report["controls"])
    if external_only and len(controls) != 87:
        raise ValueError("R4 external-only CSV requires exactly 87 scoped controls")
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=COLUMNS)
    writer.writeheader()
    for item in controls:
        observations = []
        for path in item.get("evidence_refs", [])[:12]:
            found, value = resolve_pointer(report, path)
            if found:
                observations.append(f"{path} = {_format_value(value)}")
            else:
                raise ValueError(f"Broken R4 evidence pointer for {item.get('id')}: {path}")
        writer.writerow({key: _csv_safe(val) for key, val in {
            "control_id": item["id"],
            "requirement": item["requirement"],
            "external_scope": "true" if item.get("external_scope") else "false",
            "collection_attempted": "true" if item.get("collection_attempted") else "false",
            "active_probe_attempted": "true" if item.get("active_probe_attempted") else "false",
            "evidence_state": item["evidence_state"],
            "evidence_gap_reason": item.get("evidence_gap_reason") or "",
            "public_coverage": item["public_coverage"],
            "observations": " ; ".join(observations)[:MAX_EVIDENCE_PREVIEW],
            "evidence_refs": " ; ".join(item.get("evidence_refs", [])),
            "source_attempts": json.dumps(item.get("source_attempts", {}),
                                          ensure_ascii=False, sort_keys=True),
            "collection_limitation": item.get("limitation", ""),
            "proposed_method": item.get("planned_method", ""),
        }.items()})
    return output.getvalue()
