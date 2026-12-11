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
- R2: versioned, requirement-specific source inventory with explicit WSB relationships and independent applicability rules. After fixing nine known false associations, both `python3 tools/verify_r2.py` and `python3 tools/verify_r2_semantics.py` passed: 345 individually authored associations, 101 independent semantic anchors, 80 sections and seven explicitly unmapped clauses. See [current remediation decision](../research/r2-semantic-remediation.md) and [historical failure report](../research/r2-independent-review-2026-12-12.md). These source-to-control associations are not ASVS equivalence or website safety evidence.
- R3: define each control's objective evidence and acceptance rules, including independent source-clause checks when ASVS conformity is sought; distinguish evidence insufficiency, failure and N/A.
- R4: design reporting and evidence import contracts; require redaction and scope metadata.
- R5: review candidate evidence sources and owner-side tools; assess coverage and reliability using local fixtures.
- R6: validate reporting against synthetic cases and authorized internal assessment evidence; review false positives and false negatives.

Exit criteria for each control: exact source pointer or explicit WSB extension, applicability, priority rationale, evidence requirements, acceptance criteria, limitations, remediation guidance, review date. Never mark complete by counting tools alone.
