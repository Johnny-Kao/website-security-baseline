# Keyless external tools — research status

No API keys, accounts or paid dependencies are required for the offline
adapter. This work does not change the 87-control evidence denominator.

| Tool | Current integration | Limit |
| --- | --- | --- |
| OpenSSL x509 | Executes against a supplied single public PEM certificate | Does not establish live deployment or hostname trust |
| Lighthouse | Imports selected fields from existing JSON | Does not launch browser audits or assign security verdicts |
| urlscan.io | Existing R4 historical public-index adapter | Existing public results only |
| Common Crawl | Existing R4 historical public-index adapter | Existing public index only |
| OWASP Secure Headers | Imports supplied JSON reference inventory | Reference only; no site comparison |
| MDN Observatory | Imports metadata from supplied CLI/v2 JSON reports | No live scan or independently verified target binding |
| Google Safe Browsing Transparency Report | Manual public reference | No supported keyless machine API established |
| Google Web Risk | Optional separate adapter | Requires key |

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
