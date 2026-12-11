# Website Security Baseline (WSB)

Research-stage defensive assurance framework for corporate websites, CMS, membership sites and small/medium web applications. Assess owned systems or explicitly authorized environments; do not equate a URL observation with proof of backend security.

## Repository map
- [Source register](research/sources.md)
- [Draft control catalog](controls/catalog.json): 130 controls in 16 domains, preserving A01–P09 identifiers from the initial discussion.
- [Method and roadmap](docs/method.md)
- [Decision and gap log](research/decisions.md)
- [R2 independent audit: semantic mapping blocked](research/r2-independent-review-2026-12-12.md)
- [R2 source inventory and bookkeeping gate](research/r2-completion.md)
- [R2 ASVS 345-ID disposition](research/r2-asvs-345-disposition.json)
- [R2 Internet.nl 39 code-pinned website subtests](research/r2-internetnl-v1.12.1.json)
- [R2 IPA defensive guidance inventory](research/r2-ipa-chapter2.json)
- [R2 reverse traceability and origin exceptions](research/r2-control-reverse-index.json)
- [R2 governance extension (13 proposed controls)](controls/r2-governance-extension.json)
- [Offline R2 integrity QC](tools/verify_r2.py): `python3 tools/verify_r2.py` (structural PASS)
- [Independent ASVS semantic anchor gate](tools/verify_r2_semantics.py): `python3 tools/verify_r2_semantics.py` (currently FAIL)
- [Evidence import example](examples/evidence.json)

## Goal
A reproducible, configuration-driven assessment report based on reviewed security evidence and documented owner-side controls. Start with evidence import and report generation; live active testing is outside this initial scope. No target scanning, exploit checks, or external execution is implemented.

Status: R2 source inventory/referential integrity PASS, but **full R2 sign-off is BLOCKED** by independently confirmed semantic mapping errors (see [2026-12-12 audit](research/r2-independent-review-2026-12-12.md)). The original 130-control catalog remains draft; 13 extensions are candidates (B08 duplicates B02). R3 evidence-based assessment has not started. Source associations are not ASVS equivalence or certification; no live target scanner is implemented. All priority assignments are proposed, not source ratings. Never store credentials or unredacted findings.
