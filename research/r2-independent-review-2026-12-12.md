# Independent review — R2 semantic mapping (2026-12-12)

> **Historical failure report for commit `fcf5af4`.** The nine known incorrect links and mapping-generation root cause have been remediated; see [current R2 remediation](r2-semantic-remediation.md). Counts and FAIL statuses below describe the *earlier* implementation, not the current HEAD.

**Decision: FULL R2 SIGN-OFF NOT ACCEPTED.**

The previously reported `python3 tools/verify_r2.py` PASS is a **structural traceability gate** only. It confirms IDs, counts, references and bookkeeping, not that the underlying security requirement points to the appropriate WSB outcome. We independently reran the script on commit `fcf5af4` and confirmed that GitHub `main` matched the local HEAD.

## Findings

### R2-QA-01 — Known incorrect ASVS links (BLOCKER)

The versioned ASVS source text and WSB control names were compared against nine independent, high-confidence anchors. All nine anchor checks failed (9/9).

| ASVS source ID | Source requirement focus | Expected WSB | Existing WSB |
|---|---|---|---|
| v5.0.0-1.2.1 | Contextual output encoding | K10 | I07 (Cookie security) |
| v5.0.0-1.2.4 | Query parameterization / injection prevention | K01 | K10 only |
| v5.0.0-1.2.5 | OS command injection protection | K02 | K10 only |
| v5.0.0-3.4.1 | HSTS | D07 | E01, E06, I07 |
| v5.0.0-4.1.1 | Correct HTTP Content-Type | E07 | I07 |
| v5.0.0-5.3.1 | Prevent execution of public uploaded files | K11 | I07 |
| v5.0.0-7.4.1 | Session termination | I09 | L07 |
| v5.0.0-12.1.1 | Approved TLS versions | D05 | I07 |
| v5.0.0-12.2.2 | Publicly trusted TLS certificate | D03 or D04 | M07 (Crypto asset governance) |

These checks test **semantic relevance**, not full equivalence. The expected control relationships are a deliberately small negative regression suite; passing them later will not certify all 345 mappings.

### R2-QA-02 — Earlier L1 review was overwritten without reconciliation (MAJOR)

Comparing the two existing files:

- `research/r2-asvs-index.json`: first-pass 70 L1 control-intent associations.
- `research/r2-asvs-345-disposition.json`: later mapping for all levels.

**50/70** L1 candidate sets changed; **14/70** have no control-ID overlap. A change can be valid, but there is no per-change rationale or independent signoff. Some changes contradict the original source text as established above.

### R2-QA-03 — Generic reasons are not requirement-specific exclusion decisions (MAJOR)

The 345 records have only **three unique `reason` strings** and **zero `equivalence_verified=true`** values. This documents broad grouping, not 345 independently defended equivalence/duplicate/exclusion decisions.

The 208/59/78 grouping is not an independently validated coverage result. In particular, a `baseline_objective_related` classification must not be rendered as PASS against ASVS.

### R2-QA-04 — Source inventory is intact (PASS)

- The official ASVS v5.0.0 CSV source blob remains pinned; 345 IDs and level distribution 70/183/92 match the local original index.
- Internet.nl v1.12.1 code-index count: 39 website subtests across five categories.
- IPA operational control index and explanatory source distinctions are present.
- WSB 130 draft + 13 candidates remain intact; B08 duplicate of B02 is already identified.
- The structural QC and Git remote HEAD checks pass.

**Caveat:** this audit does not independently re-review every IPA subclause, Internet.nl scoring condition or licensing statement. Their presence in the index is not a guarantee of full semantic accuracy.

## Gate clarification

| Gate | Result | Claim allowed |
|---|---|---|
| R2-A: source inventory and referential integrity | PASS | IDs, reference pointers and review statuses are present |
| R2-B: source-to-WSB semantic correctness | **FAIL** | Nine known incorrect anchor relationships; do not claim complete mapping |
| R2-C: 345 source requirement-level duplication, applicability and exclusion signoff | **NOT VERIFIED** | Generic group labels and three common reasons are insufficient |
| R3: actual system evidence, PASS/FAIL criteria | NOT STARTED | No website or app certification |

**The original user-requested R2 closure requires both R2-A and R2-B/C**, not R2-A alone.

## Required remediation before lifting block

1. Restore semantically defensible ASVS L1 links from source text, using the earlier `r2-asvs-index.json` only as a *candidate*, not the ultimate authority. Record per-ID reasons for any changed association.
2. Audit all 275 L2/L3 relationships against the versioned source text. Every requirement needs a justified choice: direct baseline fit, partial fit requiring a narrower check, feature-conditional, independently testable higher assurance, duplicate or out of scope.
3. Replace boilerplate reasons with requirement-specific scope/overlap/exclusion notes; document exact source requirement ID and interpretation.
4. Rebuild the reverse index after any source mapping edits; do not manually leave stale references.
5. Run structural QA and the independent semantic regression check. Passing a small anchor suite is necessary, not sufficient.
6. Preserve historical research and clearly label all intermediate results. Do not adopt the 13 candidate controls or a website safety grade before R3 validation.

## Reproduction

```sh
python3 tools/verify_r2.py
# PASS: structural consistency
python3 tools/verify_r2_semantics.py
# FAIL: 9 out of 9 independent anchors, on 2026-12-12
```

This review did not run tests against any website, account, host, or service. The original corpus and control identities were left unchanged so the audit remains reproducible.
