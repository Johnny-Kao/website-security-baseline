# Website Security Baseline (WSB)

Research-stage defensive assurance framework for corporate websites, CMS, membership sites and small/medium web applications. Assess owned systems or explicitly authorized environments; do not equate a URL observation with proof of backend security.

## Repository map
- [Source register](research/sources.md)
- [Draft control catalog](controls/catalog.json): 130 controls in 16 domains, preserving A01–P09 identifiers from the initial discussion.
- [Method and roadmap](docs/method.md)
- [Decision and gap log](research/decisions.md)
- [R2 semantic remediation and current decision](research/r2-semantic-remediation.md)
- [R2 independent audit: historical failures and root cause](research/r2-independent-review-2026-12-12.md)
- [R2 source inventory and historical bookkeeping gate](research/r2-completion.md)
- [R2 ASVS 345-ID disposition](research/r2-asvs-345-disposition.json)
- [R2 Internet.nl 39 code-pinned website subtests](research/r2-internetnl-v1.12.1.json)
- [R2 IPA defensive guidance inventory](research/r2-ipa-chapter2.json)
- [R2 reverse traceability and origin exceptions](research/r2-control-reverse-index.json)
- [R2 governance extension (13 proposed controls)](controls/r2-governance-extension.json)
- [Offline R2 integrity QC](tools/verify_r2.py): `python3 tools/verify_r2.py` (structural PASS)
- [Deterministic semantic-index rebuild](tools/rebuild_r2_semantics.py): `python3 tools/rebuild_r2_semantics.py --check` (PASS)
- [Semantic regression across 80 ASVS sections](tools/verify_r2_semantics.py): `python3 tools/verify_r2_semantics.py` (101 anchors + 7 gaps, PASS)
- [Evidence import example](examples/evidence.json)

## Goal
A reproducible, configuration-driven assessment report based on reviewed security evidence and documented owner-side controls. Start with evidence import and report generation; live active testing is outside this initial scope. No target scanning, exploit checks, or external execution is implemented.

Status: R2 source-inventory PASS; corrected ID-specific mapping of all 345 ASVS requirements, section-specific applicability rules, and semantic regression of 101 anchors across all 80 sections PASS. See [R2 remediation](research/r2-semantic-remediation.md). Seven requirements remain explicitly outside the 130-control WSB baseline, and source associations are not ASVS conformance. Thirteen extensions remain candidates (B08 duplicates B02). R3 evidence-based assessment has not started; no live scanner is implemented. All priority assignments are proposed, not official source ratings. Never store credentials or unredacted findings.
