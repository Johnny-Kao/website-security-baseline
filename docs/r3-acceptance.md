# R3 — Control Acceptance Specification and Evidence Semantics

Status: **130/130 individually articulated draft WSB acceptance rules; 13 candidate extensions separately tracked; zero live sites assessed.** An independent read-only model reviewed all 130, originally reported 56 issues (10 BLOCKER, 45 MAJOR, 1 MINOR). Follow-up read-only model reviews now report 55 FIXED and one REJECTED concern (N03 planning versus patching), none pending. A second human signoff remains unestablished. This is an owner-side baseline, not an ASVS certification or proof that any site is secure.

## 1. Catalog and scope

The canonical WSB catalog retains 130 numbered IDs in 16 domains. The [per-control R3 acceptance rules](../controls/r3-acceptance-rules.json) supply each original ID with a separately authored:
- actual **applicability question** (including CMS administrator backends, deployed API and provider-managed functions);
- **PASS condition**, written as an observable control outcome;
- concrete **FAIL observation** that could refute the PASS;
- required evidence, permitted evidence source classes, and intended collection mode;
- a review restriction, evidence freshness qualifier and N/A safeguard;
- source pointers (or an explicit `WSB_derived` origin), original priority, `verification_level` and `draft_requires_independent_acceptance_review`.

The [candidate extension rules](../controls/r3-candidate-rules.json) contain all 13 R2 proposed controls. **B08 duplicates B02** and is marked `merge_into_existing_control`, not a distinct score. The remaining 12 are only candidates, not promoted. R3 draft totals are therefore **130 existing + 12 nonduplicative candidate enhancements**. *Do not describe this as 142 verified security controls.*

For identity-related control rules I01/I03/I08, the versioned [proposed WSB authentication benchmark](../controls/r3-auth-benchmark-v1.json) fixes the scope and numeric boundaries. Its AAL1 24-hour inactivity cap is a WSB addition beyond NIST SP 800-63B-4; do not misstate it as a NIST SHALL. Actual provider evidence and assurance classification remain mandatory.

## 2. Evidence classes and ownership

| Class | Origin | Scope and limitation |
|---|---|---|
| E | Public observation, e.g. externally visible TLS, DNS or headers | Shows configuration at a host/time; cannot prove internal code or account governance. |
| A | Authorized application test or manual verification | Need a named test account/scope, environment, deployment revision, method and safe test artifact. |
| I | Internal source code, policy as code or effective infrastructure configuration | Must show deployed/effective revision, not an unmerged branch or theoretical setting. |
| O | Operational, legal, procedural or supplier evidence | Must show responsible owner, approval/currentness and covered services. |

Evidence may come from a supplier. **Delegation is not an N/A result**: require supplier attestation with scope and freshness. Do not store production secrets, session tokens, raw private data or exploitation artifacts in this repository.

## 3. Per-control decision contract

For **each applicable control**, the evaluation system must distinguish:

- **PASS:** reviewer independently confirms all described PASS predicates for the actual asset and deployed release; required evidence is current, traceable, scoped, and covers all applicable subconditions. Importing a tool's green status by itself is insufficient.
- **FAIL:** reliable, current and correctly scoped evidence confirms at least one described disallowed condition, even if other evidence is PASS; a contradictory snapshot requires triage.
- **PARTIAL:** evidence confirms only some subconditions or coverage; no known confirmed FAIL. State precisely what remains incomplete.
- **UNKNOWN:** applicability, ownership, evidence quality/freshness or scope cannot be established. Missing evidence never becomes PASS or N/A.
- **NOT_TESTED:** the control was explicitly scheduled but no valid test/review was performed. Distinguish from UNKNOWN when the reason is missing ownership or unclear scope.
- **N/A:** an owner documents **with evidence** that the relevant technical feature/role is not present, with approval and an expiration/recheck trigger. Never infer N/A from a public homepage lacking login; its CMS management backend may still have authentication.

A *conceptual ASVS-to-WSB association* and 68 *ASVS source gaps* never produce any site outcome. If ASVS conformance is separately requested, maintain 345 original ASVS IDs, three cumulative levels, independently verified requirements and per-clause evidence.

## 4. Priority, blocking and denominators

P0/P1/P2 in the source WSB catalog are **proposed baseline priorities**, not vulnerability severity/CVSS or official source ratings. A P0 control with UNKNOWN or NOT_TESTED is an unresolved launch gate **unless an accountable owner explicitly approves a justified exception**; it is not automatically a confirmed vulnerability.

At minimum any report has three denominators:
1. **Applicability scope:** assessed applicable controls + scope-incomplete controls + documented N/A.
2. **Evidence coverage:** controls with sufficient reviewed evidence / applicable controls, with unknown and not-tested shown separately.
3. **Result:** PASS, FAIL, PARTIAL, UNKNOWN, NOT_TESTED, N/A per control and unremediated material findings, without one universal "security percentage".

Risk acceptance must record owner, affected assets, time bound, reason and compensating control if appropriate. A signed exception is not evidence that a failing technical control passes. The offline evidence summarizer reports accepted exceptions as non-PASS and labels any favorable result as **reviewer attested only, not machine-verified**.

## 5. Freshness and false assurance

- E evidence: record exact hostname, observation timestamp, source version and both IP families if relevant. A CDN can differ from origin; a single path/response does not represent every host/path.
- I evidence: bind to production release/deployment SHA and active configuration, including inherited cloud controls and policy overlays.
- A evidence: link authorized test environment, user privilege, build revision, test fixture, date and negative/positive case coverage. A mock-only test cannot establish production behavior.
- O evidence: record review period, owner, approved policy and supplier responsibilities. Restoration **must** be demonstrated by a restore record, not only a successful backup job.
- B06/G01/G02/G06: negative public malware/reputation results describe **bounded observations**, not proof of no attack. Require defined sources, lookback, scope and triage; otherwise UNKNOWN.
- D07/DNSSEC/CAA/RPKI/WAF: configuration presence or absence may be conditional; not an automatic security grade.
- WSB controls that mix several related actions are **candidate composite controls**. R3 implementation must split them into atomic test cases where one broad pass could conceal a specific failing subcondition.

## 6. Compilation and quality gates

From repo root:

```sh
python3 tools/build_r3_rules.py --check
python3 tools/build_r3_candidates.py --check
python3 tools/verify_r3_rules.py
python3 tools/verify_r3_semantics.py
python3 tools/test_r3_guards.py
python3 -m unittest discover -s tests -v
```

`r3-acceptance-*.tsv` contains independently written criterion text per original control. The generated JSON should **never** be hand-edited. Future evidence adapters operate on imported/authorized data only, without invoking arbitrary shell scripts or external network access based solely on user configuration.

**Exit state:** R3 **draft acceptance catalog complete**, with next gate requiring independent review of the 130 criteria, multi-profile synthetic acceptance tests, provider-ownership decisions and first authorized pilot. At this stage no rule is proven accurate for a real website and no PASS/FAIL security result is claimed.
