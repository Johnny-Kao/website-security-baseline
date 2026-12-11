# R2.4 — Baseline disposition and unresolved review gates

> Historical interim snapshot; gate results below reflect that stage only. Latest traceability gate: [R2 closure](r2-completion.md).

Date: 2026-12-12 JST. Status: baseline scope decision proposed; exhaustive original-source reconciliation remains PARTIAL.

## Source provenance

| Source | Reference | Use decision |
|---|---|---|
| OSH | https://github.com/OWASP/secure-headers-project/tree/d033dd044d6d8f1144c95dc0afbd451ff8418617 | Repository revision confirmed; page-to-commit equivalence and content terms not independently confirmed. Reference policy guidance only. |
| MOZ | https://github.com/MozillaFoundation/engineering-handbook/tree/9cba7f9f0cc1e0210c77604b12acb7762652b4c5 | Repository revision confirmed; handbook-specific license unresolved. Refer to release governance, not vendor-specific implementations. |
| CAN | https://www.cyber.gc.ca/en/guidance/security-considerations-your-website-itsm60005 | Rev 1, effective 2021-10-06; site modified 2022-02-11. Linked https://www.canada.ca/en/transparency/terms.html permits qualifying noncommercial reproduction; commercial redistribution of government material generally requires permission. Use independent wording and references. |
| IPA-D | https://www.ipa.go.jp/security/vuln/websecurity/about.html | 2021-03-31, edition 7 printing 4; site terms at https://www.ipa.go.jp/siteinfo.html. References only. |
| IPA-O | https://www.ipa.go.jp/security/vuln/websecurity/sitecheck.html | Prior ledger records 2019-03-06; references only. |
| AUS | https://www.cyber.gov.au/guidance/secure-your-website | Living document; copyright page reviewed 2026-01-13; CC BY 4.0 except exclusions. Attribution: © Commonwealth of Australia 2026. |
| ASVS | https://asvs.owasp.org/downloads/ | Stable 5.0.0 confirmed; CSV blob previously pinned. CC BY-SA 4.0 for adapted standard material. |
| INL | https://github.com/internetstandards/Internet.nl/tree/1d447854ccb04804484c788832653167a098073b | v1.12.1 tag confirmed; not proof that a specific deployed report used this exact source. Website CC BY 4.0 (exceptions); code Apache-2.0 per https://internet.nl/copyright/. |

## Proposed scope resolution

WSB is a compact owner-side security assurance baseline, not a competing comprehensive application verification standard. Preserve the 130 original IDs and add governance outcomes independently. Do not reproduce every upstream requirement as a mandatory WSB control. For application implementation assurance, retain the official ASVS as a separate versioned reference. A system owner selects an appropriate level based on architecture and data sensitivity, records applicable features, and supplies independent review evidence. Refer to the complete ASVS when conformity is needed; WSB does not grant ASVS conformance.

For IPA, use its implementation guidance for owner-side review, preserving alternatives and supplementary mitigation as distinct dispositions. Examples are educational rather than separate compulsory controls. Its operational guidance informs the baseline, but newer policies may supersede dated prescriptions. IPA explicitly distinguishes the limited scope of its separate diagnostic guide from a security declaration. The separate diagnostic patterns and exploit reproduction are outside the WSB reporting scope.

For Internet.nl, treat a report as a versioned external compliance observation. The official FAQ states the score is not a security assessment, and optional or recommended subtests may not contribute to the score. Preserve report provenance and limitations; do not claim completeness from the snapshot, or convert a score into overall security assurance. No need to duplicate the Internet.nl test implementation to import an existing authorized report.

## Applicability decisions

- Corporate information site: evaluate hosting, publishing, transport, third-party dependencies, privacy, integrity and operations. Application and identity requirements apply when those features exist, including the publishing backend.
- CMS: include administrative identity, author roles, editorial approval, extensions, updates and recovery.
- Membership: include personal data governance, identity provider responsibility, account lifecycle, session policy and access governance.
- Web application: include architecture, business risk, data flows, integration ownership, change control and operational recovery.
- For any profile, externally hosted or delegated services require supplier evidence; lack of owner access is UNKNOWN, not N/A.
- ASVS levels 2–3 are not automatically excluded. They remain referenced for architecture- and risk-driven independent review; all 275 rows are still marked as section candidates, not individually reviewed.
- Advanced technologies are conditional on deployment. An absent feature must be documented; unknown deployment state is UNKNOWN.

## Deduplication rules

One security outcome has one canonical owner in the catalog. Multiple standards may reference that outcome. Shared technical evidence may support multiple different outcomes without merging them. Separate organizational policy, actual implementation, monitoring and recovery where each has distinct evidence. Keep source variants, alternatives and compensating measures explicit. Do not treat supplementary controls as substitutes for root-cause corrections without documented approval.

## Gate accounting

The source register and governance-gap disposition are usable for draft baseline refinement. Original R2 goal of individually verifying all source requirements is not satisfied: 275 ASVS L2/L3 clauses still need individual review; IPA detailed Chapter 2 and clause equivalence remain open; Internet.nl canonical full subtest catalog not reconciled. Mozilla and OSH page-content licensing/version correspondence remains unresolved. No completeness claim, no automatic target testing and no exploit or scanner execution specifications.

Release gate remains PARTIAL; a change in scope or acceptance of independent reference review must be documented explicitly rather than silently redefining success.
