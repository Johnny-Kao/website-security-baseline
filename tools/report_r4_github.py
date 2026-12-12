#!/usr/bin/env python3
"""GitHub-hosted R4 missing-evidence triage; no network requests."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
from collections import Counter
from pathlib import Path

HEADERS = (
    "control_id", "external_mode", "gap_reason", "triage_category",
    "source_attempts", "safe_next_action",
)


def _pointer_exists(report: dict, pointer: str) -> bool:
    if not isinstance(pointer, str) or not pointer.startswith("/collectors/"):
        return False
    current = report
    for token in pointer.strip("/").split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or token not in current:
            return False
        current = current[token]
    return True


def validate(report: dict) -> dict:
    controls = report.get("controls", [])
    summary = report.get("summary", {})
    acceptance = summary.get("external_acceptance", {})
    excluded = summary.get("excluded_from_external_denominator", {})
    if (len(controls) != 130 or len({item["id"] for item in controls}) != 130
            or summary.get("total_controls") != 130
            or acceptance.get("denominator") != 87
            or acceptance.get("implemented_source_paths") != 87
            or excluded != {"total": 43, "requires_auth": 22, "requires_owner": 21}):
        raise ValueError("Invalid 130/87/43 R4 scope contract")
    scoped = [item for item in controls if item.get("external_scope") is True]
    if len(scoped) != 87:
        raise ValueError("Expected 87 external controls")
    collected = sum(row["evidence_state"] in ("observed", "hint_only") for row in scoped)
    missing = sum(row["evidence_state"] == "no_evidence" for row in scoped)
    attempted = sum(row["collection_attempted"] is True for row in scoped)
    probed = sum(row["active_probe_attempted"] is True for row in scoped)
    if (collected != acceptance.get("with_public_evidence")
            or missing != acceptance.get("without_public_evidence")
            or attempted != acceptance.get("collector_attempted")
            or probed != acceptance.get("active_probe_attempted")
            or missing + collected != 87):
        raise ValueError("Source attempts and evidence totals do not reconcile")
    if probed:
        raise ValueError("Hosted workflow must not perform active probes")
    for row in controls:
        refs = row.get("evidence_refs", [])
        if row.get("evidence_state") in ("observed", "hint_only") and not refs:
            raise ValueError("Claimed evidence lacks a pointer: " + row["id"])
        if not isinstance(refs, list) or not all(_pointer_exists(report, ptr) for ptr in refs):
            raise ValueError("Broken report-local evidence pointer: " + row["id"])
    return acceptance


def classify(row: dict) -> tuple[str, str]:
    statuses = row.get("source_attempts") or {}
    if (row["external_assessment_mode"] == "authorized_probe"
            and statuses.get("authorized_probes") == "not_attempted"):
        return "active_probe_not_run", (
            "Only on separately owned or expressly authorized test assets; do not probe third-party sites"
        )
    if statuses.get("reputation_feed") == "not_attempted":
        return "public_feed_not_provided", (
            "Licensed public indicator feed not provided; no match cannot imply a safe site"
        )
    reason = row.get("evidence_gap_reason")
    if reason == "source_error":
        return "source_error", "Review upstream rate limits/errors; use only permitted passive sources"
    if reason == "not_requested":
        return "source_not_requested", "Review optional public data sources and request limits"
    if reason == "no_matching_public_field":
        return "no_matching_public_field", (
            "Review public page discovery and extracted fields; absence is not a security verdict"
        )
    return "unclassified", "Review source provenance; do not fabricate evidence"


def missing_rows(report: dict) -> list[dict[str, str]]:
    validate(report)
    rows = []
    for item in sorted(report["controls"], key=lambda row: row["id"]):
        if not item["external_scope"] or item["evidence_state"] != "no_evidence":
            continue
        category, action = classify(item)
        statuses = ", ".join(
            f"{name}:{status}"
            for name, status in sorted((item.get("source_attempts") or {}).items())
        )
        rows.append({
            "control_id": item["id"],
            "external_mode": item["external_assessment_mode"],
            "gap_reason": item.get("evidence_gap_reason") or "",
            "triage_category": category,
            "source_attempts": statuses,
            "safe_next_action": action,
        })
    return rows


def _safe(value: str) -> str:
    value = str(value).replace("\x00", "").replace("\r", " ").replace("\n", " ")
    if value.lstrip().startswith(("=", "+", "-", "@", "\t")):
        return "'" + value
    return value


def render_csv(rows: list[dict[str, str]]) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=HEADERS)
    writer.writeheader()
    for row in rows:
        writer.writerow({name: _safe(row[name]) for name in HEADERS})
    return output.getvalue()


def render_markdown(report: dict) -> str:
    metrics = validate(report)
    rows = missing_rows(report)
    if len(rows) != metrics["without_public_evidence"]:
        raise ValueError("Gap rows do not reconcile with external evidence total")
    groups = Counter(row["triage_category"] for row in rows)
    target = str(report["target"]["hostname"]).replace("|", "").replace(chr(96), "")
    timestamp = str(report["collected_at_utc"]).replace("|", "")
    lines = [
        "# R4 Public Website Evidence Report", "",
        f"**Target:** {target}",
        f"**UTC collection time:** {timestamp}", "",
        "| External scope metric | Count |", "|---|---:|",
        f"| Origin observation outcome | {report.get('collection_outcome', {}).get('state', 'unreported')} |",
        f"| External controls | {metrics['denominator']} |",
        f"| Collector paths mapped, not verified | {metrics['implemented_source_paths']} |",
        f"| Controls with a source attempted | {metrics['collector_attempted']} |",
        f"| Controls with actual observations or hints | {metrics['with_public_evidence']} |",
        f"| Controls without public evidence | {metrics['without_public_evidence']} |",
        f"| Active probe controls executed | {metrics['active_probe_attempted']}/28 |",
        "| Authenticated and owner-only controls excluded | 43 |",
        f"| Public evidence rate, not a security score | {metrics['evidence_coverage_percent']}% |",
        "", "## Why evidence is missing", "",
        "| Reason | Controls |", "|---|---:|",
    ]
    lines.extend(f"| {kind} | {count} |" for kind, count in sorted(groups.items()))
    lines.extend([
        "", "## Missing-evidence controls and next action", "",
        "| ID | External method | Gap classification | Source attempts | Safe next action |",
        "|---|---|---|---|---|",
    ])
    for row in rows:
        fields = (
            row["control_id"], row["external_mode"], row["triage_category"],
            row["source_attempts"], row["safe_next_action"],
        )
        lines.append("| " + " | ".join(
            _safe(field).replace("|", "/").replace(chr(96), "'") for field in fields
        ) + " |")
    indexed = report.get("collectors", {}).get("public_indexes", {})
    lines.extend([
        "", "## Independent public indexed observations (historical)", "",
        "| Source | Lookup status | Historic observations |",
        "|---|---|---:|",
        f"| urlscan.io | {indexed.get('urlscan', {}).get('status', 'not_attempted')} | "
        f"{indexed.get('urlscan', {}).get('result_count', 0)} |",
        f"| Common Crawl | {indexed.get('commoncrawl', {}).get('status', 'not_attempted')} | "
        f"{indexed.get('commoncrawl', {}).get('record_count', 0)} |",
        f"| urlscan public result details | "
        f"{indexed.get('urlscan', {}).get('public_result_detail', {}).get('status', 'not_attempted')} | "
        f"{indexed.get('urlscan', {}).get('public_result_detail', {}).get('technologies_sampled', 0)} "
        f"technology labels |",
        "",
        "These are third-party archived records, not current-site or security-control evidence.",
        "Provider errors/rate limits are retained separately in JSON; no scan submissions are made.",
    ])
    lines.extend([
        "",
        "A mapped source is not an executed check. An executed check is not evidence.",
        "A public hint is not a vulnerability or a security/compliance PASS/FAIL.",
        "No active probes, authentication or internal controls are executed.",
        "See the attached JSON, 130-control CSV, 87-control CSV, and gap triage CSV.",
        "GitHub-hosted artifacts expire and should be treated as publicly visible.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hosted R4 evidence triage")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--triage-csv", required=True, type=Path)
    args = parser.parse_args(argv)
    src = args.report.resolve(strict=True)
    summary = args.summary.resolve()
    triage = args.triage_csv.resolve()
    if summary.parent != src.parent or triage.parent != src.parent:
        parser.error("Generated reports must be beside the source JSON")
    report = json.loads(src.read_text(encoding="utf-8"))
    markdown = render_markdown(report)
    gaps = missing_rows(report)
    summary.write_text(markdown, encoding="utf-8")
    triage.write_text(render_csv(gaps), encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write(markdown)
    print(f"Validated 130 controls; 87 external; {len(gaps)} gaps.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
