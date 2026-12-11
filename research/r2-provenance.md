# R2.3 — Provenance and licensing (2026-12-12 JST)

> Historical interim snapshot. For the updated versioned inventory and outcome, see [R2 closure](r2-completion.md).

| Source | Version / revision basis | Terms | Decision |
|---|---|---|---|
| ASVS | v5.0.0 CSV, blob 184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689 | CC BY-SA 4.0, https://github.com/OWASP/ASVS | Attribute OWASP; treat adapted ASVS mapping material as CC BY-SA 4.0; no upstream descriptions copied |
| OSH | living page; GitHub master, repo metadata inspected | Apache-2.0 repo metadata; distinguish code and site content terms | References only pending exact revision/content license |
| MOZ | living Go-Live page; repo metadata reports no SPDX license | https://www.mozilla.org/en-US/foundation/licensing/ general policy not proof of this handbook license | References only; exact license and revision unresolved |
| CAN | ITSM.60.005 rev 1 (previous R2 record) | Document-specific reuse terms not confirmed; portal terms not substituted | References only |
| IPA-D | edition 7 printing 4, 2021-03-31, Japanese PDF | https://www.ipa.go.jp/siteinfo.html and https://www.ipa.go.jp/publish/faq.html | Citation pointers only; no copied PDF, checklist text or code |
| IPA-O | 2019-03-06 | same IPA terms | Citation pointers only |
| AUS | living page | https://www.cyber.gov.au/copyright CC BY 4.0 except listed exclusions | Attribute ASD; no logos; exact document revision unresolved |
| INL | report snapshot 2026-12-11; website v1.12.1 per copyright page | https://internet.nl/copyright/ CC BY 4.0 site content, Apache-2.0 code, names/logos excluded | Attribute Internet.nl; snapshot not pinned canonical test spec |

Source-specific license terms take precedence; repository remains private and no blanket software license is selected. Do not republish source PDFs or source requirement prose. Record exact commit for living sources when available and use version-pinned references for future public release.

## R2.3 review outcomes

- ASVS: 345 exact requirement identifiers indexed across 80 sections. All 70 L1 descriptions individually read and associated by control intent; 275 L2/L3 rows retain section candidate links only. No equivalence or applicability signoff yet. Each row is explicitly pending; missing independent review cannot be converted into coverage.
- IPA-D: official checklist pp.105–108 and contents inspected. 47 implementation option rows indexed, including alternatives and supporting controls; not 47 independent mandatory controls. Chapter 2 seven sections indexed by title; Chapter 3 examples are not additional mandatory controls. Detailed Chapter 2 and individual clause equivalence unresolved.
- Internet.nl: 39 headings (37 distinct labels) from the supplied report snapshot, including two repeated RPKI labels, indexed. No claim that this is every possible subtest across versions or configurations. External compliance reports do not certify application security.
- New candidate gaps: identity provider and token governance; cryptographic inventory and lifecycle; conditional native component and real-time communications assurance; client storage lifecycle; release remediation policy; explicit routing assurance.
- Preserve 130 baseline IDs; no control approved by this pass. Research artifacts support owner-side assurance and offline reporting, not execution of automated active assessments.

R2 gate: PARTIAL. Remaining independent review of 275 ASVS L2/L3 clauses, exact IPA equivalence and detailed Chapter 2, complete canonical Internet.nl test specification and several exact source terms/revisions. The new inventories close enumeration gaps, not semantic coverage. No claim of exhaustive source mapping.
