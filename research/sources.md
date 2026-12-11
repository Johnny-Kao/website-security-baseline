# Verified source register — R2 (2026-12-12 JST)

These sources are cited, not republished. Versions, scope, conditionality and exceptions are accounted for in [R2 closure](r2-completion.md). "Mapped" means a conceptual security-outcome reference, **not** equivalence or third-party compliance certification.

| ID | Publisher / document | Canonical source | Review granularity and version | Terms / reuse decision |
|---|---|---|---|---|
| OSH | OWASP Secure Headers Project | https://secure-headers-project.owasp.org/ | Policy families, including legacy/draft status; [repository commit d033dd0](https://github.com/OWASP/secure-headers-project/tree/d033dd044d6d8f1144c95dc0afbd451ff8418617) | Apache-2.0 repository metadata; website content license not assumed. Links and independently written summaries only. |
| MOZ | Mozilla Foundation Go-Live Checklist | https://mozillafoundation.github.io/engineering-handbook/devops/go-live/ | 19 checklist topics; [repository commit 9cba7f9](https://github.com/MozillaFoundation/engineering-handbook/tree/9cba7f9f0cc1e0210c77604b12acb7762652b4c5) | Handbook-specific rights not established; cite/link only. |
| CAN | Canadian Centre for Cyber Security ITSM.60.005 | https://www.cyber.gc.ca/en/guidance/security-considerations-your-website-itsm60005 | Revision 1, 2021-10-06, 26 section/checklist groupings; body sections distinguished from checklist numbering | Reuse terms from Canadian government; commercial verbatim distribution not assumed. |
| IPA-D | 日本 IPA 安全なウェブサイトの作り方 | https://www.ipa.go.jp/security/vuln/websecurity/ | 2021-03-31 rev.7 print 4, 47 implementation options and 24 Chapter-2 guidance topics | Cite source; preserve alternative paths and historical advice; no verbatim reproduction. |
| IPA-O | 日本 IPA ウェブサイト運用管理20ヶ条 | https://www.ipa.go.jp/security/vuln/websecurity/sitecheck.html | All 20 items, 2019-03-06 | Cite original; independent summaries only. |
| AUS | Australian Signals Directorate, Secure your website | https://www.cyber.gov.au/guidance/secure-your-website | 12 advice themes, living source reviewed 2026-12-12 | Site content CC BY 4.0 except exclusions; attribute and link. |
| ASVS | OWASP Application Security Verification Standard | https://asvs.owasp.org/downloads/ | v5.0.0; official CSV blob `184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689`; 345 individual IDs and 80 sections | OWASP, CC BY-SA 4.0; derived mapping pointers separated from WSB original content. |
| INL | Internet.nl | https://internet.nl/ | 39 website subtests from [v1.12.1 repository code](https://github.com/internetstandards/Internet.nl/tree/v1.12.1/checks) (commit `1d447854ccb04804484c788832653167a098073b`) | Code Apache-2.0, website text CC BY 4.0 except marks/names; quote code IDs only. |

## Source artifacts

- [Forward source topic crosswalk](r2-crosswalk.json)
- [ASVS 345 individual source IDs and disposition](r2-asvs-345-disposition.json)
- [IPA implementation options and Internet.nl original report snapshot](r2-ipa-internetnl-index.json)
- [IPA Chapter-2 review](r2-ipa-chapter2.json)
- [Internet.nl code-pinned website test inventory](r2-internetnl-v1.12.1.json)
- [WSB reverse traceability](r2-control-reverse-index.json)
- [WSB source-origin exceptions and candidate merges](r2-origin-exceptions.json)
- [R2 closure and decision rationale](r2-completion.md)

Scope is **website** and owner-side application assurance. Internet.nl mail and internet connection services are not included in its website subtest inventory. WSB is not an officially endorsed or certified implementation of any source.
