# Website Security Baseline (WSB)

Research-stage defensive assurance framework for corporate websites, CMS, membership sites and small/medium web applications. Assess owned systems or explicitly authorized environments; do not equate a URL observation with proof of backend security.

## Repository map
- [Source register](research/sources.md)
- [Draft control catalog](controls/catalog.json): 130 controls in 16 domains, preserving A01–P09 identifiers from the initial discussion.
- [Method and roadmap](docs/method.md)
- [Decision and gap log](research/decisions.md)
- [R2 third-pass model review and 42 adjudicated findings](research/r2-third-pass-model-audit.md)
- [R2 second-pass audit (historical)](research/r2-second-pass-audit-2026-12-12.md)
- [R2 first-pass semantic remediation (historical)](research/r2-semantic-remediation.md)
- [R2 independent audit: historical failures and root cause](research/r2-independent-review-2026-12-12.md)
- [R2 source inventory and historical bookkeeping gate](research/r2-completion.md)
- [R2 ASVS 345-ID disposition](research/r2-asvs-345-disposition.json)
- [R2 Internet.nl 39 code-pinned website subtests](research/r2-internetnl-v1.12.1.json)
- [R2 IPA defensive guidance inventory](research/r2-ipa-chapter2.json)
- [R2 reverse traceability and origin exceptions](research/r2-control-reverse-index.json)
- [R2 governance extension (13 proposed controls)](controls/r2-governance-extension.json)
- [Offline R2 integrity QC](tools/verify_r2.py): `python3 tools/verify_r2.py` (structural PASS)
- [Deterministic semantic-index rebuild](tools/rebuild_r2_semantics.py): `python3 tools/rebuild_r2_semantics.py --check` (PASS)
- [Semantic regression across 80 ASVS sections](tools/verify_r2_semantics.py): `python3 tools/verify_r2_semantics.py` (94 positive anchors + 68 explicit gaps, PASS)
- [Normalized independent model audit](research/r2-secondary-model-review.json) and [all four original reports](research/secondary-review/raw/)
- [Source fingerprint manifest](research/r2-asvs-source-hashes.json) and [independent official CSV verifier](tools/verify_asvs_official_source.py)
- [Negative-test regression suite](tools/test_r2_guards.py): `python3 tools/test_r2_guards.py`
- [R3 acceptance criteria and evidence policy](docs/r3-acceptance.md)
- [R3 130 original-control draft rules](controls/r3-acceptance-rules.json) and [13 unpromoted candidates](controls/r3-candidate-rules.json)
- [R3 offline rule QC](tools/verify_r3_rules.py) and [conservative evidence summarizer](tools/r3_evaluate.py)
- [R3 independent model audit and remediation](research/r3-independent-review-2026-12-12.md)
- [R3 all-control second-model review](research/r3-secondary-model-review.json), [post-fix review](research/r3-postfix-verification.json) and [original reports](research/r3-secondary/raw/)
- [Proposed versioned identity/cryptography benchmarks](controls/r3-auth-benchmark-v1.json)
- [R3 semantic regression checks](tools/verify_r3_semantics.py) and [R3 guard mutation tests](tools/test_r3_guards.py)
- [One-command offline 13-gate QC](tools/run_quality_gates.py) and [GitHub Actions validation](.github/workflows/research-integrity.yml)
- [Synthetic R3 evidence example](examples/r3-synthetic-evidence.json) and [R3 offline tests](tests/test_r3_rules.py)
- [Evidence import example](examples/evidence.json)

## Goal
A reproducible, configuration-driven assessment report based on reviewed security evidence and documented owner-side controls. Start with evidence import and report generation; live active testing is outside this initial scope. No target scanning, exploit checks, or external execution is implemented.

Status: R2 official-source ID integrity PASS, and a separate model review covered all 345 ASVS clauses. After 42 questioned links were adjudicated, 277 conceptual WSB relations and 68 documented gaps remain; formal ASVS equivalence and second human signoff are NOT established. R3 now has individually authored draft evidence conditions for 130 original controls and 13 unpromoted extensions (B08 merges with B02). A second model flagged 56 issues; 50 corrected and confirmed on first post-fix review, one N03 critique rejected with rationale, five additional partial cases revised using bounded source-linked benchmarks. Offline 13-gate research integrity checks and 17 synthetic unit tests pass; no site or supplier evidence was evaluated. This is not a production website security grade or ASVS certification. Do not store production secrets or unredacted findings.
