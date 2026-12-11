# R2 Second-pass Audit — Source Integrity, Semantic Scope and Test-Guard Quality

> Historical second-pass state (30 gaps). The [current third-pass review](r2-third-pass-model-audit.md) independently rechecked all 345 source IDs using separate model sessions and resolved 42 questioned links, resulting in 68 catalog gaps. Historical calculations below are intentionally preserved.

Date: 2026-12-12 JST

Baseline reviewed: `aa25cb0`

Scope: OWASP ASVS v5.0.0, the 130-control draft WSB catalog and 13 candidate extensions. Other official sources remain documented in their existing R2 registers.

## Decision

| Gate | Result | Meaning |
|---|---|---|
| A. Official source identity | **PASS** | Official Git blob SHA-1 `184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689`, complete-file SHA-256 `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`, and all 345 requirement text digests match. |
| B. Structural traceability | **PASS** | 345 ASVS requirement IDs, 80 sections, 143 WSB draft/candidate IDs and reverse-source references are consistent. |
| C. Targeted semantic regression | **PASS** | 97 positive source-to-control anchors plus 30 explicit no-match anchors; together these cover all 80 sections. |
| D. Full 345-item independent semantic equivalence sign-off | **NOT ESTABLISHED** | Source-linked conceptual mapping is not the same as testing whether each ASVS clause is fully satisfied by its related WSB control; a second independent reviewer has not adjudicated every clause. |
| E. Real website/app assessment | **NOT STARTED** | No target supplied or assessed; no production security pass rate exists. |

**Do not call these outcomes a certified ASVS assessment or a website security grade.** R2 is now suitable as a versioned research source for defining R3 evidence rules; any source-specific ASVS conformance assessment must independently evaluate original ASVS clauses.

## Actual findings and fixes

### R2-QA-05 — Independent dimensions incorrectly conflated

The previous `disposition` values mixed whether a requirement was Level 3, conditional on deployed features, and related to a WSB control. **56 of 92 Level 3 clauses had been assigned `feature_conditional`**, hiding their assurance tier in reports grouped solely by that field.

The corrected schema stores the following **separately**:

- `source_level` and `assurance_tier`: L1 70, L2 183, L3 92, without any feature-based exclusions.
- `feature_gate`: section-level feature prerequisite declared (185), otherwise target-specific scope review required (160).
- `disposition`: conceptual association to WSB (315) or explicit missing sufficiently specific WSB counterpart (30).
- `applicability_decision`: `not_evaluated_without_target` for all 345; this is not a PASS, FAIL or N/A.
- `equivalence_verified`: false for every requirement. A conceptual association is not clause equivalence.

These attributes are now verified independently in `tools/verify_r2.py`. A Level 3 clause can simultaneously be feature-gated and have a conceptual WSB link or no adequate WSB counterpart.

**Limitation:** the 80 section-level `feature_gate` rules are research scoping heuristics, not complete requirement-by-requirement applicability determinations. The exact applicability decision requires service architecture and feature evidence at R3.

### R2-QA-06 — Overly broad security-control associations

An additional **23 source requirements** were explicitly reclassified from weak conceptual links to `explicit_source_gap`, increasing the well-documented total from **7 to 30**. This does not mean 30 active vulnerabilities or 30 mandatory new WSB controls.

Representative findings:

| Official ASVS requirements | Previous overly broad control | Why separate |
|---|---|---|
| V1.4.2 | K10 generic input validation | Native integer overflow is an implementation/memory-safety assurance issue. |
| V4.2.1–V4.2.3, V4.2.5 | L03 API schema validation | HTTP message framing, proxy interpretation and generated-message consistency need protocol-level requirements; JSON/API schema validation does not establish these. |
| V4.3.2 | L03 API schema validation | Restricting GraphQL introspection is a distinct GraphQL deployment setting. |
| V4.4.2 | L01 API authentication | WebSocket Origin validation is separate from API identity verification and browser CORS. |
| V10.3.5 / V10.4.13–V10.4.16 | L01 or L07 | OAuth sender-constrained tokens, PAR, token-binding and strong asymmetric client authentication are role-specific protocol safeguards. |
| V11.2.4–V11.2.5 | M01 sensitive storage protection | Constant-time operations and padding-oracle-safe cryptographic failure handling are not storage encryption guarantees. |
| V15.3.6–V15.3.7 | K10 or L03 | Prototype pollution and HTTP parameter pollution need specialized design or code-review conditions. |
| V17.2.2–V17.2.3, V17.2.8 | D06, L01, D04 | Media DTLS-SRTP profiles and SDP fingerprint checks are not equivalent to HTTPS cipher policy, API authentication or public TLS chains. |

All 30 source-gap records remain independently relevant only when applicable to a target application. Their full original IDs and distinct rationales are preserved in `r2-asvs-curation-v*.tsv` and the generated `r2-asvs-345-disposition.json`.

### R2-QA-07 — Source integrity and mutable output verification

The official ASVS v5.0.0 English CSV was retrieved independently from the versioned GitHub `v5.0.0` ref and matched the pinned Git object exactly. The new manifest `r2-asvs-source-hashes.json` preserves per-clause SHA-256 values, levels and sections, not verbatim copyrighted descriptions. `verify_asvs_official_source.py` checks a separately supplied official CSV against the Git Blob, full-file SHA-256, and 345 exact source field digests.

The report JSON is deterministically reconstructed from curated semantic TSV, separate section applicability TSV, official section labels and source digest manifest. `--check` fails if generated JSON becomes stale or is directly modified.

### R2-QA-08 — Negative-test behavior verified

`tools/test_r2_guards.py` modifies **only an isolated temporary copy** of the repo to assert the tests reject:

1. A known wrong control assignment.
2. Direct changes to the generated mapping while leaving curated source unchanged.
3. Tampering with a source requirement hash.
4. Replacing a Level 3 source tier with Level 1.
5. Tampering with the curated mapping input.
6. Changing the official CSV text.

All six negative checks rejected the bad input as intended. This does not prove detection of **every** semantic error: 97 anchor cases cover all 80 sections, not all 345 individual links.

## Reproducibility

From the repository root:

```sh
python3 tools/rebuild_r2_semantics.py --check
python3 tools/verify_r2.py
python3 tools/verify_r2_semantics.py
python3 tools/test_r2_guards.py
```

For full provenance checking, obtain the exact OWASP ASVS v5.0.0 English CSV from the pinned GitHub path and run:

```sh
python3 tools/verify_asvs_official_source.py --csv /path/to/official-ASVS-5.0.0.csv
python3 tools/test_r2_guards.py --csv /path/to/official-ASVS-5.0.0.csv
```

Neither workflow contacts or scans any website. The repository does not contain the ASVS source prose or production credentials.

## R3 acceptance implications

- Never transform `conceptual_association` into an automated security PASS.
- Keep `source_level`, feature prerequisites, WSB relationship and source-specific evaluation status orthogonal.
- Separate section-level feature-screening from per-clause applicability and target evidence.
- Distinguish a WSB catalog gap from an actual website defect.
- Require objective source-specific evidence, freshness, ownership and known false-negative/false-positive limits before a finding can be scored.
- Audit Level 1/2/3 using official requirement IDs; a single broad WSB control can relate to many ASVS clauses but cannot certify all of them.
- The original 130-control draft and 13 extensions remain unpromoted; B08/B02 duplication decision is unchanged.

## Review limitations

This review independently confirmed source-file integrity, performed focused semantic scrutiny of high-risk overbroad associations and implemented cross-sectional regression and mutation checks. It **did not** constitute a second independent human adjudication of every ASVS requirement, a full re-examination of all non-ASVS source prose, or testing of any website. R2 semantic documentation is now substantially safer to use as a research reference, but the full formal-equivalence claim remains unsubstantiated.
