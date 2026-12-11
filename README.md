# Website Security Baseline (WSB)

Research-stage defensive assurance framework for corporate websites, CMS, membership sites and small/medium web applications. Assess owned systems or explicitly authorized environments; do not equate a URL observation with proof of backend security.

## Repository map
- [Source register](research/sources.md)
- [Draft control catalog](controls/catalog.json): 130 controls in 16 domains, preserving A01–P09 identifiers from the initial discussion.
- [Method and roadmap](docs/method.md)
- [Decision and gap log](research/decisions.md)
- [R2 baseline scope and source disposition](research/r2-baseline-disposition.md)
- [R2 governance extension (13 proposed controls)](controls/r2-governance-extension.json)
- [Evidence import example](examples/evidence.json)

## Goal
A reproducible, configuration-driven assessment report based on reviewed security evidence and documented owner-side controls. Start with evidence import and report generation; live active testing is outside this initial scope. No target scanning, exploit checks, or external execution is implemented.

Status: R0/R1 draft; source-by-source reconciliation and validation pending. No certification claim. All priority assignments are proposed, not official source ratings. Do not store production credentials or unredacted findings in this repository.
