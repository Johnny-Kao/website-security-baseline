# Assessment method and roadmap

## Profiles
S1 corporate information site; S2 CMS; S3 membership; S4 web application. Apply by feature and data sensitivity, not solely by label; document nonapplicability. Hosted services may provide evidence for shared controls, but ownership remains explicit.

## Evidence and results
E: public observations; A: authorized application review; I: internal configuration/source evidence; O: operational records. Evidence must be scoped, timestamped, attributable and redacted; record collection limitations. External observations cannot certify internal controls. Results: PASS (sufficient evidence), FAIL (confirmed nonconformance), PARTIAL, UNKNOWN (insufficient evidence), NOT_TESTED, N/A (justified). Separate execution errors from security outcomes. Missing data never becomes PASS. Distinguish observed absence of known threats from evidence of absence.

P0/P1/P2 indicate proposed control priority, not finding severity. Report known severe risks independently from control coverage. A material unresolved P0 or blocking finding prevents unconditional acceptance. Report applicable controls, completed reviews, conformance among reviewed controls and unresolved controls separately; no universal safety percentage.

## Planned architecture
Versioned control catalog -> validated local assessment configuration -> import authorized evidence and manual attestations -> deterministic evaluation -> redacted JSON and human-readable report. No arbitrary target scanning or shell commands from configuration. Credentials stay outside repository. Prefer an offline, fixture-tested reporting core; avoid automatically triggering active testing. Each evidence source is separately reviewed before adoption, with license, provenance, version, data-handling and scope constraints recorded. No network execution is included in this milestone.

## Research stages
- R0: verify and version source register; record retrieval dates and licenses.
- R1: normalize draft controls; check IDs, deduplication and feature applicability.
- R2: [current third-pass audit](../research/r2-third-pass-model-audit.md) of all official ASVS v5.0.0 source IDs using four independent model sessions, with 42 questioned associations explicitly resolved. Effective mapping: 277 conceptual links and 68 independently listed catalog gaps; a human second assessor and full formal equivalence signoff are NOT established. Source text hashes, 80 sections and official levels remain intact.
- R3: [130 original WSB draft control acceptance rules](r3-acceptance.md) now specify applicability, independent pass and fail conditions and evidence expectations; 13 candidate extensions stay unpromoted. Generated rules and 12+ synthetic unit tests pass offline. First independent R3 reviewer signoff, target-specific evidence and a genuine authorized site assessment are still needed.
- R4: design reporting and evidence import contracts; require redaction and scope metadata.
- R5: review candidate evidence sources and owner-side tools; assess coverage and reliability using local fixtures.
- R6: validate reporting against synthetic cases and authorized internal assessment evidence; review false positives and false negatives.

Exit criteria for each control: exact source pointer or explicit WSB extension, applicability, priority rationale, evidence requirements, acceptance criteria, limitations, remediation guidance, review date. Never mark complete by counting tools alone.
