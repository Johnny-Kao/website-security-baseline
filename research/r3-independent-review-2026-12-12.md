# R3 Independent Draft Review, Remediation and Evidence Gate — 2026-12-12

## Research status

**130/130 original WSB controls have explicit applicability, PASS and FAIL predicates, evidence classes and required artifacts. This is a reviewable R3 DRAFT, not a completed website safety assessment.** Thirteen additional governance controls remain proposed, with B08 merged into B02 rather than double counted.

Two separate read-only Codex model sessions reviewed the entire original R3 rule catalog by exact ID (64 A–H, 66 I–P). All 130 IDs were checked exactly once, and findings were normalized from individual rows rather than trusted aggregate text.

| Outcome in original independent model review | Count |
|---|---:|
| BLOCKER | 10 |
| MAJOR | 45 |
| MINOR | 1 |
| Flagged total | **56** |
| No issue flagged | **74** |

Raw independent assessments: [A–H](r3-secondary/raw/wsb-r3-secondary-a-h.json), [I–P](r3-secondary/raw/wsb-r3-secondary-i-p.json). Normalized [130-ID review ledger](r3-secondary-model-review.json). This is external **model** opinion, not a second human auditor's signoff.

## Remediation decisions

All 56 previously flagged IDs received individually changed or explicitly adjudicated criteria. The separate read-only *post-fix* model checked **all 56 flags** and returned:

| Post-fix outcome | Count |
|---|---:|
| FIXED | 50 |
| PARTIAL | 5 |
| REJECTED original concern | 1 |
| OPEN | 0 |

The independent model affirmed 29/29 corrected A–H flags. For I–P, it reported 21 FIXED, 5 PARTIAL, and one REJECTED: **N03** is *End-of-life component replacement plan*, a planning control, not proof that software is already patched. An N03 planning PASS requires a separate active technical finding for unsupported deployment under H01/H02/H03; technical failures are not treated as resolved.

Five partial cases **I01, I03, I08, L06, N05** received a further narrow revision after this first post-fix model review. They now include:

- I01: concrete two-factor privileged administrator benchmark and phishing-resistant option; no email-only MFA or uncontrolled recovery bypass.
- I03: explicit OWASP-aligned password hashing minimum (Argon2id 19 MiB, t=2, p=1; scoped alternative algorithms).
- I08: session classes with a proposed AAL1 benchmark of no more than 30 days overall / 24 hours inactivity, AAL2 of 24 hours overall / 1 hour inactivity, AAL3 of 12 hours overall / 15 minutes inactivity.
- L06: mandatory effect-safe replay suppression or strict idempotence for state-changing callbacks; provider retries do not authorize duplicate privileged actions.
- N05: full reconciliation across secret metadata, repositories, historical CI logs, artifacts, registries and deployed runtime configuration.

The [auth benchmark](../controls/r3-auth-benchmark-v1.json) cites [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal/) and [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Important: NIST's AAL1 overall 30-day recommendation and AAL2 24-hour/1-hour recommendations are **SHOULD**, not universal legal requirements. NIST does **not** generally mandate an AAL1 idle timeout: **24-hour AAL1 inactivity is an additional WSB proposal**, not a NIST rule. OWASP's Argon2id configuration is a recommended minimum example, not proof of resistance to every deployment-specific threat.

## Explicit exception and source-origin rules

A signed remediation exception is never technical PASS by itself. Relevant draft rules were changed for C06, C07, H01–H04 and N02. N03 may PASS *as a migration planning control* while the actual unsupported deployment remains non-PASS under the technology controls. The offline evaluator records accepted risks as non-PASS and marks every result **reviewer-attested metadata only**, rather than machine-proven compliance.

Rules J07 and L06 are explicitly tagged `WSB_derived` with their original research-origin decisions instead of silently attributing them to an official ASVS clause. A conceptual source link is not formal equivalence.

## Technical implementation and QC

- Four authored original-control TSVs compile deterministically into [130 draft rule JSON](../controls/r3-acceptance-rules.json).
- Thirteen candidate rules remain in a separate file; B08 maps to B02.
- [R3 semantic checks](../tools/verify_r3_semantics.py) guard 55 previously flagged security-control IDs and two specific provenance checks, plus versioned MFA, password-storage and session policy thresholds.
- [R3 negative QA](../tools/test_r3_guards.py) deliberately corrupts seven temporary-copy control outputs and confirms tests reject them.
- [R3 synthetic unittest suite](../tests/test_r3_rules.py) covers 17 offline scenarios, including future-dated evidence, stale evidence, string `"false"` misuse, cross-asset/release claims, risk acceptance, exact result vocabulary and no uncontrolled N/A.
- [Offline evaluator](../tools/r3_evaluate.py) reads authorized/synthetic evidence metadata but **does not validate the truth of attached findings**. Unassessed controls remain UNKNOWN and output must be written only under gitignored `results/`.
- [One-command research QC](../tools/run_quality_gates.py) performs 14 fixed offline integrity checks. CI workflow [research-integrity.yml](../.github/workflows/research-integrity.yml) does the same without scanning any site.

Commands:

```sh
python3 tools/run_quality_gates.py
python3 tools/r3_evaluate.py --input examples/r3-synthetic-evidence.json --output results/r3-synthetic-summary.json
```

The synthetic fixture is **not a site result**. Its six statuses illustrate the output contract, not a baseline pass rate.

## Remaining independent assurance boundaries

1. The corrected control text has passed structural and sampled semantic guards, but all 130 requirements have not been signed by an independent **human** domain reviewer.
2. An additional targeted independent model review of five revised requirements found four FIXED and one PARTIAL (I08/AAL1 bound). After applying a documented proposed 30-day overall / 24-hour inactivity AAL1 profile, a final independent read-only model review marked I08 FIXED. The [56-issue closeout ledger](r3-review-closeout.json) confirms 55 FIXED and one reasoned rejection (N03). None of these constitutes second-human signoff or actual site verification.
3. There is **no authorized real target** or external/internal evidence. No site PASS, vulnerability count, CVSS rating or safety claim can be made.
4. The ASVS source-mapping research has 277 conceptual relations, 68 explicit source-to-WSB gaps and many broader non-equivalent mappings. WSB is not an ASVS certification substitute.
5. R3 is a reproducible **draft rule/evidence contract**; R4/R5 tooling and first real authorized pilot have not yet been validated.

Do not promote this R3 draft into an unconditional production-grade security assurance engine solely on the basis of the **local** offline QC green check.

### GitHub Actions infrastructure blocker

GitHub Actions run [48863178206](https://github.com/Johnny-Kao/website-security-baseline/actions/runs/48863178206) for commit `60d74c8` did not start a runner (0 execution steps). The GitHub Check Run annotation states that recent account payments failed or the Actions spending limit needs increasing. This is **billing/infrastructure blocked before test execution**, not a verified code failure. Local Python QC passed; the owner must resolve the GitHub Billing & plans restriction before hosted CI can supply an independent runner execution record.
