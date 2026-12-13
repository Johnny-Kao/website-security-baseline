# Keyless external tools — research status

## Mandatory tool admission policy

Free of charge, no API key, no account, and permitted programmatic use are mandatory for external tools. Key-dependent services are excluded, including optional adapters. GitHub-hosted execution is retained; no operator-machine installation is required. Existing public reports and public reference datasets may be reused according to provider terms. New active assessments are not part of this research integration. Imported evidence must retain its source and scope and must not be promoted into a verified control solely because a tool returned a result.

This work does not change the 87-control evidence denominator.

| Tool | Current integration | Limit |
| --- | --- | --- |
| OpenSSL x509 | Executes against a supplied single public PEM certificate | Does not establish live deployment or hostname trust |
| Lighthouse | Imports selected fields from existing JSON | Does not launch browser audits or assign security verdicts |
| urlscan.io | Existing R4 historical public-index adapter | Existing public results only |
| Common Crawl | Existing R4 historical public-index adapter | Existing public index only |
| OWASP Secure Headers | Imports supplied JSON reference inventory | Reference only; no site comparison |
| MDN Observatory | Imports metadata from supplied CLI/v2 JSON reports | No live scan or independently verified target binding |
| Google Safe Browsing Transparency Report | Manual public reference | No supported keyless machine API established |
| Google Web Risk / VirusTotal | Excluded | API key required |

Run the offline adapter with `python3 tools/import_keyless_reports.py --lighthouse-json REPORT --certificate-pem CERT`
against reviewed files. Inputs may contain confidential material; do not commit
raw reports or credentials to this public repository. The adapter outputs a separate JSON evidence annex, or attaches it to a supplied R4 JSON report using the offline input option. The annex does not modify R4 control results.

Additional offline inputs: `--mdn-json`, `--owasp-reference-json`, and optional `--r4-report-json`. All inputs are supplied files; output goes to stdout. No API calls are made. MDN retains only algorithm/version and format metadata; OWASP retains only reference count and input fingerprint. Neither is counted as target evidence.

Official references:
- https://developer.chrome.com/docs/lighthouse/overview
- https://docs.openssl.org/master/man1/openssl-x509/
- https://secure-headers-project.owasp.org/code-snippets/
- https://github.com/mdn/mdn-http-observatory/blob/main/README.md

QC is GitHub-hosted and uses only synthetic inputs and a locally generated
synthetic certificate. No live website is contacted. Main remains unchanged
pending review.

## Upstream format verification

The offline compatibility test uses selected metadata projections from upstream Lighthouse sample_v2.json, MDN README CLI/v2 examples, and OWASP headers_add.json. The source blob identifiers are recorded in tests/fixtures/keyless_upstream_projections.json. These are deliberately reduced fixtures, not complete live scanner outputs. The CLI test attaches all three inputs to a synthetic R4 report and verifies that the original 130 controls and summary remain unchanged. OpenSSL is exercised separately with a generated synthetic certificate. This verifies offline report processing, not unattended target scanning or end-to-end live collection.
