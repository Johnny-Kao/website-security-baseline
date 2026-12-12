"""Terminal entry point for R4 Public Mode, without any security scoring."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .mapping import ROOT, load_mapping
from .public import PublicTargetError, collect_public, report_json
from .reporting import export_csv

DEFAULT_OUTPUT = ROOT / "results" / "r4-public-observations.json"


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Collect bounded, public, unauthenticated metadata for a host you own or are authorized to assess."
    )
    ap.add_argument("--list-coverage", action="store_true", help="Show all 130 public-source mappings offline")
    ap.add_argument("--target", help="Public hostname or HTTP(S) URL; only the origin is observed (URL paths/queries ignored)")
    ap.add_argument("--ack-authorized", action="store_true",
                    help="Confirm permission for the small number of HTTP/DNS/TLS requests")
    ap.add_argument("--include-http-redirect", action="store_true",
                    help="Optionally send one no-cookie plain HTTP GET / to observe redirect, without following")
    ap.add_argument("--allow-same-registrable-redirect", action="store_true",
                     help="With --include-http-redirect, observe one HTTPS canonical www/non-www target after fresh DNS validation")
    ap.add_argument("--follow-https-canonical", action="store_true",
                    help="Collect one HTTPS 301/302/307/308 www/non-www canonical root and its fixed public metadata (no other redirects)")
    ap.add_argument("--crawl-pages", type=int, default=0,
                    help="Opt in to bounded same-host HTTPS public-link crawl (0-20; default 0)")
    ap.add_argument("--collect-static-assets", action="store_true",
                    help="Opt in to bounded same-host script/stylesheet metadata acquisition; source is discarded")
    ap.add_argument("--public-intel", action="store_true",
                    help="Opt in to up to three bounded CT/Archive requests (crt.sh, conditional Cert Spotter fallback, Wayback)")
    ap.add_argument("--public-indexes", action="store_true",
                    help="Opt in to read-only public urlscan and Common Crawl history lookup; no new scans submitted")
    ap.add_argument("--threat-feed-file", type=Path,
                    help="Optional public hostname-indicator text feed stored under gitignored results/")
    ap.add_argument("--threat-feed-category", choices=["unspecified", "malware", "phishing"],
                    default="unspecified", help="Operator-declared feed type. Unspecified is used only for B06; cannot establish G01 or G02.")
    ap.add_argument("--probe-plan", type=Path,
                    help="Optional explicitly authorized public endpoint/TCP/harmless-marker plan in results/; never used by default")
    ap.add_argument("--asset-bytes", type=int, default=128 * 1024,
                    help="Maximum bytes read per opt-in static asset (1024-131072)")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                    help="Private output under repository results/ (gitignored)")
    args = ap.parse_args()

    if args.list_coverage:
        if args.target:
            ap.error("--list-coverage cannot be combined with --target")
        rows = load_mapping()
        print(json.dumps({"scope": "Public Mode only", "count": len(rows), "controls": rows},
                         ensure_ascii=False, indent=2))
        return 0
    if not args.target:
        ap.error("Specify --target or --list-coverage")
    if not args.ack_authorized:
        ap.error("Explicit authorization is required: pass --ack-authorized for your own or permitted domain")
    dest = args.output.expanduser().resolve()
    if not dest.is_relative_to((ROOT / "results").resolve()):
        ap.error("Reports can only be saved under the gitignored results/ directory")
    if dest.suffix.lower() != ".json":
        ap.error("The JSON report path must end with .json; a CSV file is generated alongside it")
    try:
        report = collect_public(args.target,
                                include_http_redirect=args.include_http_redirect,
                                timeout=args.timeout,
                                crawl_pages=args.crawl_pages,
                                collect_static_assets=args.collect_static_assets,
                                asset_bytes=args.asset_bytes,
                                allow_same_registrable_redirect=args.allow_same_registrable_redirect,
                                follow_https_canonical=args.follow_https_canonical,
                                public_intel=args.public_intel,
                                public_indexes=args.public_indexes,
                                threat_feed_file=args.threat_feed_file,
                                threat_feed_category=args.threat_feed_category,
                                probe_plan_file=args.probe_plan)
    except (PublicTargetError, ValueError) as exc:
        ap.error(str(exc))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(report_json(report), encoding="utf-8")
    csv_path = dest.with_suffix(".csv")
    csv_path.write_text(export_csv(report), encoding="utf-8")
    external_path = dest.with_name(dest.stem + "-external-87.csv")
    external_path.write_text(export_csv(report, external_only=True), encoding="utf-8")
    print(f"Saved public observations: {dest}")
    print(f"Saved 130-control evidence table: {csv_path}")
    print(f"Saved 87-control external acceptance table: {external_path}")
    print("Collection outcome:", report["collection_outcome"]["state"])
    indexed = report["collectors"].get("public_indexes", {})
    print("Public historical index lookups:", {
        key: indexed.get(key, {}).get("status", "not_attempted")
        for key in ("urlscan", "commoncrawl")
    })
    print("Evidence state counts:", report["summary"]["evidence_states"])
    external = report["summary"]["external_acceptance"]
    print(f"External-only (87): mapped={external['implemented_source_paths']}, "
          f"collector_attempted={external['collector_attempted']}, "
          f"with_evidence={external['with_public_evidence']}, "
          f"no_evidence={external['without_public_evidence']}.")
    print(f"Authorized active probe controls actually executed: "
          f"{external['active_probe_attempted']}/{external['authorized_probe_controls']}.")
    print(f"Non-public controls excluded: {report['summary']['excluded_from_external_denominator']['total']}")
    print("No vulnerability, safety, compliance or ASVS PASS/FAIL evaluation was performed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
