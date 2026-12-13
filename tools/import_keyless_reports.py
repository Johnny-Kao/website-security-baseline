"""Normalize supplied Lighthouse JSON and public PEM certificates offline.

No network access, target discovery, scanner launch or security verdicts.
The output contains selected factual metadata, never raw report details.
"""
import argparse
import hashlib
import json
import math
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

MAX_REPORT = 20 * 1024 * 1024
MAX_CERT = 64 * 1024


def read_bounded(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds size limit")
    return data


def origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("invalid origin")
    host = parsed.hostname
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
        raise ValueError("invalid hostname")
    port = parsed.port
    return parsed.scheme + "://" + host + (":" + str(port) if port else "")


def lighthouse(data):
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("audits"), dict):
        raise ValueError("invalid Lighthouse report")
    version = doc.get("lighthouseVersion")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
        raise ValueError("invalid Lighthouse version")
    categories = doc.get("categories", {})
    if not isinstance(categories, dict):
        raise ValueError("invalid categories")
    scores = {}
    for name in ("performance", "accessibility", "best-practices", "seo"):
        item = categories.get(name)
        if isinstance(item, dict):
            score = item.get("score")
            if type(score) in (int, float) and math.isfinite(score) and 0 <= score <= 1:
                scores[name] = score
    return {"source": "Lighthouse", "version": version, "status": "imported",
            "origin": origin(doc.get("finalDisplayedUrl") or doc.get("finalUrl") or doc.get("requestedUrl")),
            "category_scores": scores,
            "limitation": "Existing report only; category scores are not security verdicts.",
            "input_sha256": hashlib.sha256(data).hexdigest()}


def certificate(data, runner=subprocess.run):
    if len(data) > MAX_CERT or not re.fullmatch(
            rb"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", data):
        raise ValueError("expected a single public PEM certificate")
    proc = runner(["openssl", "x509", "-inform", "PEM", "-noout", "-dates", "-sha256", "-fingerprint"],
                  input=data, capture_output=True, timeout=5, check=True)
    fields = {}
    for line in proc.stdout.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"notBefore", "notAfter"}:
            if not re.fullmatch(r"[A-Za-z0-9 :+-]{1,80}", value):
                raise ValueError("invalid certificate date")
            fields[key] = value
        elif sep and key.lower() == "sha256 fingerprint":
            if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}", value):
                raise ValueError("invalid fingerprint")
            fields["sha256_fingerprint"] = value
    if set(fields) != {"notBefore", "notAfter", "sha256_fingerprint"}:
        raise ValueError("incomplete OpenSSL output")
    return {"source": "OpenSSL x509", "status": "imported", **fields,
            "limitation": "Supplied certificate only; hostname, trust chain and live deployment are not verified.",
            "input_sha256": hashlib.sha256(data).hexdigest()}



def mdn_observatory(data):
    """Accept an existing MDN v2/CLI report; retain only provider summary."""
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise ValueError("invalid MDN report")
    scan = doc.get("scan", doc)
    if not isinstance(scan, dict):
        raise ValueError("invalid MDN summary")
    base = {"source": "MDN HTTP Observatory",
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "limitation": "Existing provider summary; target and freshness are not independently verified."}
    if scan.get("error"):
        return {**base, "status": "error", "reason": "provider reported an error"}
    version = scan.get("algorithmVersion", scan.get("algorithm_version"))
    if type(version) is not int or version < 1:
        raise ValueError("invalid MDN algorithm version")
    return {**base, "status": "imported", "algorithm_version": version,
            "report_format": "cli" if "scan" in doc else "v2",
            "scope": "unverified_external_report"}


def owasp_reference(data):
    """Register a supplied OWASP reference without treating it as observed evidence."""
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("headers"), list):
        raise ValueError("invalid OWASP header reference")
    headers = doc["headers"]
    if not headers or len(headers) > 256:
        raise ValueError("invalid reference size")
    names = set()
    for item in headers:
        if not isinstance(item, dict):
            raise ValueError("invalid header entry")
        name = item.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", name):
            raise ValueError("invalid header name")
        if not isinstance(item.get("value"), str):
            raise ValueError("invalid reference value")
        names.add(name.lower())
    return {"source": "OWASP Secure Headers Project", "status": "imported",
            "scope": "reference_only", "reference_header_count": len(names),
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "limitation": "Reference inventory only; no comparison against a website is performed."}



def quality_report(data, kind):
    """Import only aggregate counts from existing accessibility/markup reports."""
    doc = json.loads(data)
    if kind == "axe-core":
        groups = ("passes", "violations", "incomplete", "inapplicable")
        if not isinstance(doc, dict) or any(not isinstance(doc.get(k), list) for k in groups):
            raise ValueError("invalid axe-core result")
        if any(not isinstance(item, dict) for k in groups for item in doc[k]):
            raise ValueError("invalid axe-core entry")
        counts = {k: len(doc[k]) for k in groups}
    elif kind == "Pa11y":
        issues = doc.get("issues") if isinstance(doc, dict) else doc
        if not isinstance(issues, list):
            raise ValueError("invalid Pa11y result")
        counts = dict.fromkeys(("error", "warning", "notice"), 0)
        for item in issues:
            if not isinstance(item, dict) or item.get("type") not in counts:
                raise ValueError("invalid Pa11y issue")
            counts[item["type"]] += 1
    elif kind == "W3C Nu Checker":
        if not isinstance(doc, dict) or not isinstance(doc.get("messages"), list):
            raise ValueError("invalid Nu Checker result")
        counts = dict.fromkeys(("info", "error", "non-document-error"), 0)
        for item in doc["messages"]:
            if not isinstance(item, dict) or item.get("type") not in counts:
                raise ValueError("invalid validation message")
            counts[item["type"]] += 1
    else:
        raise ValueError("unsupported report")
    return {"source": kind, "status": "imported", "scope": "website_quality_only",
            "counts": counts, "input_sha256": hashlib.sha256(data).hexdigest(),
            "limitation": "Supplied report only; not a security or conformance verdict."}


def axe_report(data):
    return quality_report(data, "axe-core")


def pa11y_report(data):
    return quality_report(data, "Pa11y")


def nu_report(data):
    return quality_report(data, "W3C Nu Checker")


def attach_annex(report, observations):
    """Return a report with a separate offline annex; never alter control results."""
    if not isinstance(report, dict) or not isinstance(report.get("summary"), dict):
        raise ValueError("invalid R4 report")
    if report["summary"].get("total_controls") != 130 or not isinstance(report.get("controls"), list) or len(report["controls"]) != 130:
        raise ValueError("expected R4 130-control report")
    if "offline_external_annex" in report:
        raise ValueError("report already has an offline annex")
    return {**report, "offline_external_annex": {
        "schema_version": "1.0", "scope": "offline supplemental information",
        "observations": observations,
        "limitations": ["Not independently verified against the target.",
                        "Does not change R4 control results or coverage counts."]}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lighthouse-json", type=Path)
    parser.add_argument("--certificate-pem", type=Path)
    parser.add_argument("--mdn-json", type=Path)
    parser.add_argument("--owasp-reference-json", type=Path)
    parser.add_argument("--r4-report-json", type=Path, help="Add annex to a supplied report; write JSON to stdout")
    parser.add_argument("--axe-json", type=Path)
    parser.add_argument("--pa11y-json", type=Path)
    parser.add_argument("--nu-json", type=Path)
    args = parser.parse_args()
    if not (args.lighthouse_json or args.certificate_pem or args.mdn_json or args.owasp_reference_json or args.axe_json or args.pa11y_json or args.nu_json):
        parser.error("provide at least one offline input")
    observations = []
    for path, limit, adapter in ((args.lighthouse_json, MAX_REPORT, lighthouse),
                                 (args.certificate_pem, MAX_CERT, certificate),
                                 (args.mdn_json, MAX_REPORT, mdn_observatory),
                                 (args.owasp_reference_json, MAX_REPORT, owasp_reference),
                                 (args.axe_json, MAX_REPORT, axe_report),
                                 (args.pa11y_json, MAX_REPORT, pa11y_report),
                                 (args.nu_json, MAX_REPORT, nu_report)):
        if path is None:
            continue
        try:
            observations.append(adapter(read_bounded(path, limit)))
        except (ValueError, OSError, subprocess.SubprocessError):
            observations.append({"source": adapter.__name__, "status": "error",
                                 "reason": "invalid or unavailable input/tool"})
    output = {"schema_version": "1.0", "collection_mode": "offline_keyless",
              "observations": observations}
    if args.r4_report_json:
        try:
            output = attach_annex(json.loads(read_bounded(args.r4_report_json, MAX_REPORT)), observations)
        except (ValueError, OSError):
            parser.exit(2, "Invalid R4 report input.\n")
    print(json.dumps(output, indent=2, allow_nan=False))
    return int(any(item["status"] == "error" for item in observations))


if __name__ == "__main__":
    raise SystemExit(main())
