# R4 keyless source admission — 2026-12-13

Scope: source research and privacy transparency evidence review. No new target
scans, target-specific automated collection, or vulnerability checks were
performed. Do not count a source admission as new target evidence.

## WhoGetsMyData — admitted for privacy evidence review

- Documentation: https://whogetsmydata.com/api
- Data portal: https://whogetsmydata.com/open-data
- Terms: https://whogetsmydata.com/terms (updated 2026-10-09)
- Methodology: https://whogetsmydata.com/methodology
- Public aggregate statistics: https://whogetsmydata.com/statistics

Free documented JSON/CSV access, no account or API key. Read limit 120 per
10 minutes per IP; honor provider limits and opt-outs. Reports and open data
are CC BY 4.0, including commercial use; retain attribution, source link,
scan date and modification notice. Do not present as legal or security
certification.

A retrieved aggregate API snapshot contained 99,061 websites and explicitly
stated that this was not a representative web sample. The API snapshot was
cached; this is evidence that the format exists, not a current database count.
No individual target report or new scan was requested.

Potential new privacy evidence: consent observations, policy coverage,
third-party data recipients, browser versus source-only method. Provider
inferences, potential data, historical observations, blocked pages and
observed data must remain distinct. M02/M06/G07 are conceptual references,
not newly verified controls. Missing results are unknown.

## Other candidates

| Source | Decision | Reason |
| --- | --- | --- |
| DuckDuckGo Tracker Radar | Hold | CC BY-NC-SA 4.0; commercial use requires separate license |
| Disconnect Tracking Protection | Hold | CC BY-NC-SA 4.0; similar scope and license restriction |
| HTTP Archive | Hold | Offline downloads exist; BigQuery needs Google account and bulk data is expensive to process; bounded keyless retrieval not verified |
| OpenSSF Scorecard | Separate repository-owner review | OSS project health, not deployed website assurance; upstream BigQuery dataset retired |
| OSV-Scanner / dep-scan | Separate owner-side review | Requires owned dependency inventory or SBOM; cannot establish deployed components from a URL |

References:
- https://github.com/duckduckgo/tracker-radar
- https://github.com/disconnectme/disconnect-tracking-protection
- https://httparchive.org/docs/guides/getting-started
- https://github.com/ossf/scorecard
- https://google.github.io/osv-scanner/usage/offline-mode/
- https://owasp.github.io/www-project-dep-scan/

Decision: prioritize privacy evidence review with explicitly supplied existing
reports. Keep commercial-use eligibility open as a conservative design
choice; if research-only licensing is desired, reconsider NC datasets
separately. No implementation or change in the 87-control denominator.
No live coverage improvement measured.
