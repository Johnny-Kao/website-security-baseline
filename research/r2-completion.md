# R2 Closure — Source Traceability and Scope Disposition

> **Historical snapshot, superseded.** This document contains the earlier structural PASS and earlier count of 23 source-origin exceptions. The [independent audit](r2-independent-review-2026-12-12.md) identified nine wrong semantic associations. The [first remediation](r2-semantic-remediation.md) fixed those; the [second-pass audit](r2-second-pass-audit-2026-12-12.md) subsequently separated source-level from feature scope, verified source text digests, and documented 30 WSB source gaps. Current count is 22 origin exceptions. Original tables below are preserved for historical traceability.

**Review date:** 2026-12-12 JST

**Gate:** R2 source-accounting and scope-disposition **PASS**; independent requirement equivalence and actual security controls **NOT VERIFIED**.

**Meaning:** The framework has a reproducible, source-linked research inventory and a reason for every mapped, conditional, inherited, excluded, or independently proposed control. This does **not** certify ASVS, IPA, or any website.

## Deliverables and explicit accounting

| Inventory | Count | Evidence |
|---|---:|---|
| Existing WSB draft controls | 130 | [catalog.json](../controls/catalog.json) |
| WSB governance extension proposals | 13 | [r2-governance-extension.json](../controls/r2-governance-extension.json) |
| ASVS v5.0.0 requirement IDs | 345 | [r2-asvs-345-disposition.json](r2-asvs-345-disposition.json) |
| ASVS sections / chapters | 80 / 17 | Official CSV at pinned ref and R2 verifier |
| IPA-D Chapter 1 implementation option identifiers | 47 | [r2-ipa-internetnl-index.json](r2-ipa-internetnl-index.json) |
| IPA-D Chapter 2 defensive guidance topics | 24 (seven sections) | [r2-ipa-chapter2.json](r2-ipa-chapter2.json) |
| IPA-O operational checklist | 20 | [r2-crosswalk.json](r2-crosswalk.json) |
| Internet.nl v1.12.1 website subtests | 39 | [r2-internetnl-v1.12.1.json](r2-internetnl-v1.12.1.json) |
| Other official source topic relationships | 99 total topic/checklist associations, **not** additional unique requirements | [r2-crosswalk.json](r2-crosswalk.json) |
| WSB controls with no original direct crosswalk reference | 23 (all justified) | [r2-origin-exceptions.json](r2-origin-exceptions.json) |
| Controls with reverse crosswalk entries | 143 accounted for, including zero-reference exceptions | [r2-control-reverse-index.json](r2-control-reverse-index.json) |

Counts in separate inventories overlap. **Do not add them** to calculate a number of independent security requirements.

## Eight source-specific decisions

| Source | Reviewed granularity | Disposition |
|---|---|---|
| OWASP ASVS 5.0.0 | 345 official numbered requirements, levels and source descriptions; independent concept / feature-role grouping for each | External normative application verification reference, not reproduced as 345 unconditional WSB mandatory controls |
| OWASP Secure Headers | policy families, legacy/obsolete status and browser compatibility | Source-linked browser and header outcomes; deprecated and draft-specific configuration not automatically mandatory |
| Mozilla Go-Live | 19 handbook checklist topics | Governance and release evidence retained; brand/vendor-specific examples not mandatory |
| Canada ITSM.60.005 rev 1 | 26 chapter/checklist groupings; 3.3 redundancy, 9.4 awareness, operations and incident readiness distinguished | Organizational and infrastructure assurance, with source chapter anchors; numbering discrepancies documented |
| IPA-D edition 7 printing 4 | 47 Chapter 1 alternative/supporting options; 24 Chapter 2 topics across 2.1–2.7 | Root-cause countermeasures are distinguished from supplementary controls; 2021 EV browser UI and feature-phone guidance treated as historical |
| IPA-O 20ヶ条 | 20 numbered operating practices | Operations, hardening, rights and review controls; overlap explicitly mapped |
| Australia ASD Secure your website | 12 major advice topics | Domain, provider, content integrity, operations and recovery; legal/contractual applicability conditional |
| Internet.nl v1.12.1 | 39 canonical website tests extracted from versioned `checks/categories.py`; scoring distinction read from `checks/scoring.py` | Imported third-party standards observations only; not a web application vulnerability or safety conclusion |

### ASVS clause disposition

The 345 individual records are [available here](r2-asvs-345-disposition.json):

| Category | Requirements | Meaning |
|---|---:|---|
| `baseline_objective_related` | 208 | Concept related to a WSB outcome; **not** requirement equivalence |
| `feature_conditional` | 59 | Specialized features or roles (e.g. GraphQL, WebSockets, OAuth authorization server, WebRTC) require applicability evidence |
| `enhanced_assurance_reference` | 78 | Higher-assurance requirements remain individually referenced; baseline coverage cannot establish conformance |
| Total | **345** | Each has an exact ID, level, association, applicability rule and rationale |

**Method limit:** This classification combines independent review of the versioned requirement text and consistent rule-assisted topical grouping. It is **not** 345 signed manual tests, not a clause-by-clause pass/fail assessment of a target, and not a claim every requirement can be met by existing WSB controls. Requirements with only broad outcome matches must remain independent when evaluating ASVS compliance. For Level 2/3 evidence, evaluate original source clause and system risk independently. The official ASVS standard remains the authoritative text.

### IPA and Internet.nl distinctions

IPA's 47 implementation-option identifiers do not represent 47 universal compulsory controls. Several are alternative paths; others mitigate risk without fixing root causes. Chapter 2 topic IDs `2.6.scope` and `2.7.1` etc. are **WSB review anchors**, not claimed to be formal IPA paragraph numbers. The 2021 EV "green browser identity" recommendation is marked `deprecated` and is not accepted as modern evidence.

Internet.nl canonical code listing is five IPv6, two DNSSEC, twenty-three HTTPS, five application privacy/security options, four RPKI tests. Official reporting may omit disabled tests; source statuses/weights differ from WSB priority. The user-supplied report snapshot has repeated rendered labels; the versioned code identifiers resolve that ambiguity. The mail and connection scopes are **not** part of the website report and are separately excluded. This review does not recreate or launch any test.

## Deduplication and exclusions

- **B08 → B02:** Candidate B08 domain/certificate renewal lifecycle overlaps B02. The candidate is explicitly marked `merge-into-B02` and must **not** be promoted as a second independently scored control. R3 will enhance B02 evidence rather than double count.
- **F01/F04/F08 vs G01–G08:** Exposure of sensitive artifacts and integrity of published content have distinct outcomes and evidence. Do not merge simply because both can be caused by compromise.
- **Ixx vs Lxx:** Human authentication/session management is distinct from protocol and service authorization. OAuth authorization-server controls apply only when that server role exists.
- **P01/P02/P10:** Logging existence, retention/integrity and operational review are different control outcomes.
- **O04/O06/O08:** Backup creation, proven restoration and risk-based recovery objectives are distinct; replication is not a substitute for restoration testing.
- **C06:** A WAF is conditional defense-in-depth, never accepted as a substitute for fixing an exploitable application vulnerability.
- **HSTS/preload, DNSSEC, DANE, RPKI, IPv6, post-quantum support:** Context-specific standards compliance; absence is not automatically a severe exploitation finding.
- **Tools/vendors named in source checklists:** Mapped to the objective, not prescribed as mandatory implementations.
- **IPA Chapter 3 examples:** Explanatory examples, not additional normative requirements.
- **Mozilla handbook implementation filenames and vendors:** Not independently required.
- **ASVS WebRTC / OAuth provider / GraphQL / WebSocket:** Applicable only if actual feature and role exist; lacking feature evidence yields UNKNOWN, not assumed N/A.
- **Internet.nl email and connectivity tests:** Separate service scope; no claim of website application assurance.
- **Commercial reuse of third-party written material:** Source links and separately written WSB descriptions are used instead of republication of third-party original text.

The [23 source-origin exceptions](r2-origin-exceptions.json) record independent WSB extensions, broad-topic links and the B08 merge decision. None is left silently source-less.

## Version, licensing and provenance

| ID | Pinned source / temporal reference | Handling |
|---|---|---|
| ASVS | v5.0.0 source CSV blob `184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689` | CC BY-SA 4.0 attribution to OWASP; references and independent associations, no copied requirement prose |
| OSH | GitHub commit `d033dd044d6d8f1144c95dc0afbd451ff8418617` | Repo Apache-2.0 metadata applies to repo code; separate site-content terms not assumed |
| MOZ | Handbook commit `9cba7f9f0cc1e0210c77604b12acb7762652b4c5` | No handbook-specific grant established; link and summarize independently |
| CAN | ITSM.60.005 rev 1, 2021-10-06 | Canada government terms apply; do not redistribute text as third-party license is ambiguous for a future commercial tool |
| IPA-D | Edition 7, printing 4, 2021-03-31 | Cite original, independently paraphrase; retain historical constraints |
| IPA-O | 2019-03-06 checklist | Cite original, independently paraphrase |
| AUS | Living page checked 2026-12-12 | CC BY 4.0 with exceptions: content attribution, exclusions retained |
| INL | Git tag v1.12.1 commit `1d447854ccb04804484c788832653167a098073b` | Code Apache-2.0; website content CC BY 4.0, names/logos exempt |

Pinned GitHub commits establish **repository revisions**, not necessarily that the rendered guidance site at any given time is built from those commits. They make future review repeatable. For pages without fixed source commits, document retrieval date and re-review upon updates. Unconfirmed reproduction rights block redistribution of verbatim content, not private original interpretation/source linkage.

## Gate conditions and transition

**R2 research traceability gate: PASS** subject to the explicitly bounded aim above:
1. Each source has a version/retrieval anchor and a documented reuse decision.
2. Numbered inventories accounted for and verified; source sections and optional branches recorded.
3. Every WSB original/candidate control has direct source pointer(s) or an explicit exception.
4. Duplicate controls, feature conditions and out-of-scope items have documented reasons.
5. Offline regression check passes: `python3 tools/verify_r2.py`.

**Not included in R2 signoff:** evidence of actual website safety; full ASVS equivalence; a test tool selection; verified implementation of controls; source copyright clearance for verbatim redistribution. Those cannot be inferred from inventory completeness.

**R3 entry:** Define each control's operational applicability, *objective* pass/fail evidence requirements, owner/supplier boundaries, freshness, severity policy and remediation. De-duplicate B08 first. Maintain the ASVS independent clause ledger for any chosen ASVS assessment level. Avoid interpreting source associations as certification.

No active scan against third-party targets occurred in R2.
