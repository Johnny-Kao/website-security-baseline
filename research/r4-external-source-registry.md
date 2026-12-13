# R4 external source registry — 2026-12-14

Admission requirements: free, no API key, no registration, permitted
programmatic use. Licensing and availability must be verified before adoption.
This registry is not a list of automated collectors.

| Source | Intended scope | Integration status | Reference |
| --- | --- | --- | --- |
| WhoGetsMyData | Privacy transparency, existing reports | Candidate; aggregate endpoint previously reviewed; individual report retrieval unverified | https://whogetsmydata.com/api |
| WhoTracks.Me | Historical privacy research | Candidate; verify dataset release and applicable license before reuse | https://github.com/whotracksme/whotracks.me |
| Ghostery TrackerDB | Privacy taxonomy reference | Candidate; verify applicable dataset license | https://github.com/ghostery/trackerdb |
| Princeton Web Census | Historical privacy research | Candidate; historical data, verify license and data access | https://webtransparency.cs.princeton.edu/webcensus/data-release/ |
| Princeton Privacy Policies Corpus | Historical policy research | Candidate; verify access and license | https://privacypolicies.cs.princeton.edu/ |
| OpenWPM | Owner-side privacy testing | Separate owner-side workflow, not integrated | https://github.com/openwpm/OpenWPM |
| TLSRef | Configuration reference | Candidate reference only, not observations | https://configurator.tlsref.org/ |
| Conftest | Owner-side configuration review | Separate offline owner workflow, not integrated | https://github.com/open-policy-agent/conftest |
| Pa11y | Accessibility | Offline aggregate report adapter | https://github.com/pa11y/pa11y-reporter-json |
| axe-core | Accessibility | Offline aggregate report adapter | https://github.com/dequelabs/axe-core/blob/develop/doc/API.md |
| W3C Nu Checker | Markup conformance | Offline aggregate report adapter | https://github.com/validator/validator/wiki/Output-%C2%BB-JSON |
| WSG Check | Sustainability | Candidate; verify supported output format and maintenance status | https://github.com/ivanoats/wsg-check |

The three quality adapters consume supplied JSON and retain counts and input
fingerprint, not raw HTML, selectors, URLs or issue details. Their results
remain independent of the 130 security controls. No new live scanner,
target-specific external data collection, or new security coverage was
implemented. See tools/import_keyless_reports.py for offline flags
--axe-json, --pa11y-json and --nu-json.
