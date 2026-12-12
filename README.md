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
- [56-issue final independent-model review ledger](research/r3-review-closeout.json)
- [R3 all-control second-model review](research/r3-secondary-model-review.json), [post-fix review](research/r3-postfix-verification.json) and [original reports](research/r3-secondary/raw/)
- [Proposed versioned identity/cryptography benchmarks](controls/r3-auth-benchmark-v1.json)
- [R3 semantic regression checks](tools/verify_r3_semantics.py) and [R3 guard mutation tests](tools/test_r3_guards.py)
- [One-command offline 15-gate QC](tools/run_quality_gates.py) and [GitHub Actions workflow](.github/workflows/research-integrity.yml)
- [Synthetic R3 evidence example](examples/r3-synthetic-evidence.json) and [R3 offline tests](tests/test_r3_rules.py)
- [R4 Public Mode Python collector](r4_public/__main__.py), [implemented-source mapping](controls/r4-public-coverage.tsv), [130-control external black-box methods research](research/r4-external-test-capability.tsv) and [CLI usage/scope](docs/r4-public-collection.md)
- [R4 JSON + 130-row inventory / 87-row external acceptance CSV](r4_public/reporting.py), [external-only acceptance regression tests](tests/test_r4_external_acceptance.py) and [HTTPS canonical + CT fallback regression tests](tests/test_r4_canonical.py)
- [Offline R4 collection QC](tools/verify_r4_public.py) and [synthetic tests](tests/test_r4_public.py)
- [Read-only existing public-index adapters](r4_public/external_sources.py): urlscan.io + Common Crawl history, with [offline provider contract tests](tests/test_r4_public_indexes.py)
- [Evidence import example](examples/evidence.json)

## GitHub-hosted R4 reports — no local installation required

[Open the R4 hosted evidence workflow](https://github.com/Johnny-Kao/website-security-baseline/actions/workflows/r4-hosted-report.yml), select **Run workflow**, and enter an explicitly permitted public hostname. The initial example scans `google.com` using bounded unauthenticated observations only. All requests and temporary files run on a **GitHub-hosted Linux runner**, not on the operator's Mac.

Each completed run has a readable **Job summary** with a per-control missing-evidence table and an **Artifacts** download containing:
- `r4-hosted-report.json`: full source observations and evidence references.
- `r4-hosted-report.csv`: all 130 controls, including 43 out-of-scope ones.
- `r4-hosted-report-external-87.csv`: only the 87 in-scope external controls.
- `r4-hosted-summary.md`: summary plus per-control evidence gaps and safe next actions.
- `r4-hosted-gap-triage.csv`: every external control lacking evidence, with source attempts and diagnosis.

**Retention and visibility:** reports are kept in GitHub Actions as **30-day artifacts**, not committed into the repository's Git history. This repository is public; treat artifacts as publicly accessible. Do not scan private targets or include secrets, credentials or restricted results. The hosted workflow **never enables active probe profiles**. The existing R2/R3/R4 offline research-integrity workflow remains separate and does not scan websites.

## Goal
A reproducible, configuration-driven factual report generator for public website origins, based on a versioned 130-control catalog. **Stage acceptance is reliable report generation, not a security PASS/FAIL or any fixed percentage of controls with evidence.** Public hostnames and pasted HTTP(S) page URLs are normalized to their origin; an unreachable domain produces a recorded DNS-unavailable report rather than an invented result. R4 Public Mode collects bounded public HTTP/TLS/DNS/RDAP information, robots.txt, sitemap metadata, resource references, with opt-in canonical HTTPS www/non-www root collection and same-host page/asset observation. Optional public-index adapters call existing urlscan.io and Common Crawl services and preserve historical observations separately from live target evidence, including a bounded readback of previously computed Wappalyzer technology labels and outbound link domains. Optional CT data has a documented fallback, and reports export JSON, a 130-row catalog inventory, and a dedicated 87-row external acceptance table. No login, form submission, vulnerability fuzzing, unsanctioned port sweeps, or security PASS/FAIL judgments are implemented.

Status: R2 official-source integrity PASS, with 277 conceptual WSB relations and 68 explicit gaps after independent model review; formal ASVS equivalence and second human signoff NOT established. R3 has draft criteria for 130 original controls and 13 unpromoted extensions (B08 merges into B02). Second-model review found 56 issues; 55 were revised and model-rechecked as FIXED, and one N03 concern was rejected with documented rationale. The expanded R4 Public Mode now provides 10 direct-field and 77 public-indicator collection pathways (87 total); 22 additional controls require authorized identities and 21 require owner-side records. Public indicator pathways include two opt-in third-party data sources and individually scoped, opt-in known-endpoint probes: a configured test method is not the same as observed evidence. These are implementation pathways, not verified security controls. A new 130-ID external testing research matrix includes passive collection, active owned-host probing, authenticated black-box testing, public clues and true owner-side requirements. Public google.com observations are now collected using GitHub-hosted Actions, with reports uploaded as workflow artifacts rather than stored on the operator's computer; no authorized active vulnerability assessment or ASVS certification has been performed. Evidence states distinguish actual observations/hints, no evidence, authentication-required and owner-required controls; these are not security verdicts. Do not store secrets or unredacted findings.
