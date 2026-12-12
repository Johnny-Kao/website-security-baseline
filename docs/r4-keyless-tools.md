# Keyless external tools — research status

No API keys, accounts or paid dependencies are required for the offline
adapter. This work does not change the 87-control evidence denominator.

| Tool | Current integration | Limit |
| --- | --- | --- |
| OpenSSL x509 | Executes against a supplied single public PEM certificate | Does not establish live deployment or hostname trust |
| Lighthouse | Imports selected fields from existing JSON | Does not launch browser audits or assign security verdicts |
| urlscan.io | Existing R4 historical public-index adapter | Existing public results only |
| Common Crawl | Existing R4 historical public-index adapter | Existing public index only |
| OWASP Secure Headers | Reference standard; no new adapter yet | Not a scan result |
| MDN Observatory | Candidate for importing existing authorized reports | Not implemented |
| Google Safe Browsing Transparency Report | Manual public reference | No supported keyless machine API established |
| Google Web Risk | Optional separate adapter | Requires key |

Run the offline adapter with `python3 tools/import_keyless_reports.py --lighthouse-json REPORT --certificate-pem CERT`
against reviewed files. Inputs may contain confidential material; do not commit
raw reports or credentials to this public repository. The adapter outputs
a separate JSON evidence annex and does not modify the R4 control results.

Official references:
- https://developer.chrome.com/docs/lighthouse/overview
- https://docs.openssl.org/master/man1/openssl-x509/
- https://secure-headers-project.owasp.org/

QC is GitHub-hosted and uses only synthetic inputs and a locally generated
synthetic certificate. No live website is contacted. Main remains unchanged
pending review.
