# R2.1 — Source reconciliation (2026-12-12 JST)

Status: PARTIAL. Baseline catalog remains unchanged; this is a review ledger, not an executable testing specification. Scope: owner-side security assurance. No target assessment or scanning performed.

## Source review ledger

| Source | Reviewed material | Version / provenance | Remaining work |
|---|---|---|---|
| OSH | [Response Headers](https://secure-headers-project.owasp.org/response-headers/), lifecycle taxonomy | Living page, retrieved 2026-12-12 | Pin revision; review applicability and license |
| MOZ | [Go-Live Checklist](https://mozillafoundation.github.io/engineering-handbook/devops/go-live/) | Living page, retrieved 2026-12-12 | Pin handbook commit and license |
| CAN | [ITSM.60.005](https://www.cyber.gc.ca/en/guidance/security-considerations-your-website-itsm60005), contents and section 2 checklist | Revision 1, 2021-10-06 | Read detailed sections and terms; use section headings rather than inconsistent checklist numbering |
| IPA-D | [安全なウェブサイトの作り方](https://www.ipa.go.jp/security/vuln/websecurity/), chapter index | Version unresolved | Review individual chapters and publication terms |
| IPA-O | [運用管理20ヶ条](https://www.ipa.go.jp/security/vuln/websecurity/sitecheck.html) | Page reachable, main checklist not extracted in this pass | Retrieve authoritative checklist body, then reconcile all 20 items |
| AUS | [Secure your website](https://www.cyber.gov.au/guidance/secure-your-website), sections on protection, hosting, operations | Living page, retrieved 2026-12-12 | Pin revision if available and terms |
| ASVS | [Official release information](https://github.com/OWASP/ASVS#latest-stable-version---500) | v5.0.0, May 2025; CC BY-SA 4.0 | Review released Level 1 requirements and applicability of higher levels; record exact versioned identifiers; do not use master |
| INL | [Report explanation](https://internet.nl/faqs/report/) | Page footer v1.12.1; retrieved 2026-12-12 | Pin test specification, category/subtest version and terms |

## Initial defensive governance reconciliation

Candidate associations, not equivalence claims. Partial coverage is explicit. Source-specific mechanisms are not mandatory by default.

| Source pointer | WSB candidate | Disposition / delta |
|---|---|---|
| MOZ: risk assessment, security review | A04, P07 | Partial; explicit pre-release risk review and approval absent |
| MOZ: privacy policy | M02, M06 | Partial; organization-specific policy compliance needs explicit treatment |
| MOZ: automated tests | N07, N08 | Partial; define general release quality evidence separately from regression evidence |
| MOZ: emergency contacts | A02, P08 | Covered in intent; contributors.json is implementation-specific |
| MOZ: deployment permission | N06 | Covered in intent |
| MOZ: data storage and backups | M01, O04, O05 | Covered in intent; restore evidence separate |
| MOZ: supported runtime | H02 | Covered in intent; Node-specific guidance conditional |
| MOZ: monitoring and error alerts | O03, P01, P04 | Partial; operational error escalation explicit |
| CAN §1.1 | A04 | Partial; record confidentiality, integrity, availability and data owners |
| CAN §3.3 | O07 | Partial; resilience through redundancy is distinct from rollback |
| CAN §9.1–9.3 | P01–P06, P08, H01–H04 | Partial; review patch policy and operations responsibility |
| CAN §9.4 | none | Gap: security awareness and training |
| CAN §10 | A06, P08 | Partial; peer cooperation and official contacts are resources, not universal mandatory controls |
| AUS: domain renewal | B02 | Partial; continuity of renewal responsibility and notification |
| AUS: hosting selection | A03, O05, P05, M06 | Partial; provider assurance, jurisdiction and shared responsibilities |
| AUS: administrative privilege review | J03, J06 | Partial; periodic recertification distinct from departure revocation |
| AUS: backups and updates | O04, H01–H04 | Covered in intent; include managed service obligations |
| AUS: review, report and recover | P05–P09, O06 | Partial; reporting obligations depend on jurisdiction |
| INL: scoring and scope | docs/method.md | External compliance scores are source-specific observations, never overall assurance or proof of absence |
| OSH: lifecycle taxonomy | E01–E10 | Partial; obsolete policies must not earn compliance credit; browser scope differs from API clients |

## Candidate gap register (not yet catalog additions)

- G-R2-01: formal release risk review and approval (MOZ).
- G-R2-02: organization security/privacy policy obligations (MOZ, AUS).
- G-R2-03: business-critical service redundancy and resilience (CAN §3.3).
- G-R2-04: workforce awareness and role-specific training (CAN §9.4).
- G-R2-05: hosting provider assurance, data jurisdiction and shared responsibility (AUS).
- G-R2-06: periodic entitlement recertification (AUS).
- G-R2-07: policy lifecycle and deprecation handling (OSH).
- G-R2-08: native component memory safety as conditional owner-side review (IPA-D §1.10, chapter index only).
- G-R2-09: routing integrity as conditional infrastructure assurance (INL).
- G-R2-10: incident notification duties and escalation (AUS).
- G-R2-11: emergency operational continuity and ownership of renewal (AUS).
- G-R2-12: source-specific applicability, revision and license tracking (all).

## Gate

No claim of exhaustive bidirectional mapping. Do not assign new control IDs until duplication, applicability and source terms are reviewed. Next: reconcile the remaining primary text and versioned requirement inventory, then review gaps and approve catalog revisions. Owner-side evidence, manual attestations and offline reporting remain the implementation scope. No active probes, payloads, target enumeration, tool execution recipes or exploitation workflows are included.
