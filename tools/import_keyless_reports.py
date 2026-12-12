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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lighthouse-json", type=Path)
    parser.add_argument("--certificate-pem", type=Path)
    args = parser.parse_args()
    if not (args.lighthouse_json or args.certificate_pem):
        parser.error("provide at least one offline input")
    observations = []
    for path, limit, adapter in ((args.lighthouse_json, MAX_REPORT, lighthouse),
                                 (args.certificate_pem, MAX_CERT, certificate)):
        if path is None:
            continue
        try:
            observations.append(adapter(read_bounded(path, limit)))
        except (ValueError, OSError, subprocess.SubprocessError):
            observations.append({"source": adapter.__name__, "status": "error",
                                 "reason": "invalid or unavailable input/tool"})
    print(json.dumps({"schema_version": "1.0", "collection_mode": "offline_keyless",
                      "observations": observations}, indent=2, allow_nan=False))
    return int(any(item["status"] == "error" for item in observations))


if __name__ == "__main__":
    raise SystemExit(main())
