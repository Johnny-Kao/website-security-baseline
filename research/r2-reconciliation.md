# R2.2 reconciliation — 2026-12-12 JST

> Historical interim snapshot. For current gate status and complete traceability, see [R2 closure](r2-completion.md).

Status: PARTIAL, not a release gate. The 130-control catalog is unchanged. [Crosswalk](r2-crosswalk.json) contains 99 checklist/topic associations, plus ASVS chapter orientation. "Covered" means overlap in intent, not validated equivalence. No live target testing or executable scanner specification.

## Provenance and review
- IPA-O: dated 2019-03-06, all 20 numbered entries reviewed. The earlier extraction blocker is resolved.
- Mozilla: all 19 checkbox lines addressed, including organization-specific implementation choices.
- Canada: section 2 checklist and contents reviewed. Use the body section names/contents as reference because section 2 numbering is inconsistent for session and input validation topics. Some grouped sections still require detailed reading.
- Australia: main recommendation sections reviewed; hosting advice is conditional on service model and jurisdiction.
- Secure Headers: policy families and lifecycle reviewed; no blanket requirement for every header. Working drafts, legacy policies and compatibility are distinguished.
- IPA-D: 11 chapter topics identified; detailed chapter review and version still unresolved.
- Internet.nl: FAQ explains score, optional tests and execution errors; website categories are identified. Subtest-level mapping is unresolved.
- ASVS: official downloads page identifies stable v5.0.0; GitHub contents API retrieved CSV from ref v5.0.0, blob SHA 184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689. Parsed 345 rows and 345 unique IDs. New requirements by level: L1 70, L2 183, L3 92 (cumulative totals 70, 253, 345). 17 chapters. Chapter-level associations do not establish requirement-level coverage. CSV contents not copied; original ASVS is CC BY-SA 4.0. The release-tag API returned 404, but the official ref and CSV were available via contents API.

## Decisions and gaps
Retain source outcome, not vendor-specific implementation. Mozilla-specific contact file and monitoring vendor are not mandatory. Conditional WAF, isolation, redundancy, and monitoring depend on architecture and service risk. Retain current password guidance rather than older complexity prescriptions. Internet.nl email/connection tests are separate scope; its score cannot be promoted to a security grade. ASVS L1 alone does not cover security operations; V16 has no L1 requirement. OAuth/OIDC, self-contained tokens and WebRTC need feature applicability review, not universal requirements.

Candidate additions or refinements (not approved):
- Release risk review and signoff; security/privacy policy ownership.
- Provider evidence and service responsibility; domain renewal continuity.
- Periodic account recertification; staff security awareness.
- Periodic log review, escalation and jurisdiction-specific incident reporting.
- Backup and service resilience objectives, including risk-based redundancy.
- Remediation of previously disclosed data; browser policy lifecycle.
- Conditional cryptographic key governance, routing integrity and native component assurance.
- Feature-specific identity/integration protocols and real-time communications.

## Completion gate
The crosswalk is not yet exhaustive. The open gates are exact source revision/license review for living documents, IPA-D detailed clauses, Canada grouped detailed clauses, ASVS 345 individual applicability/mapping decisions, and Internet.nl exact subtest scope. No claim of R2 completion or R3 readiness. Existing IDs preserved; no changes to production environments. Proposed gap additions remain separate until reconciliation and deduplication. Future reporting operates on owner-side evidence and local fixtures.
