#!/usr/bin/env python3
"""Independent, targeted R3 semantic regression against known false-PASS defects.

This verifies only high-confidence problem cases found by the second-model
review. Successful checks do not sign off all 130 individual acceptance rules.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
RULES={r["id"]:r for r in json.loads(
    (ROOT/"controls/r3-acceptance-rules.json").read_text(encoding="utf-8")
)["rules"]}

# Exact, independently chosen invariants. Checked against CURRENT authored rule
# text but maintained separately from the rule generator.
INVARIANTS={
    "A04":[("fail_condition","regardless of signed risk exceptions")],
    "B02":[("fail_condition","operational expiry alert")],
    "B05":[("fail_condition","lacks valid CAA")],
    "C02":[("fail_condition","ingress or egress")],
    "C03":[("fail_condition","unapproved identity")],
    "C04":[("fail_condition","unauthorized identity")],
    "C05":[("fail_condition","regardless of documentation")],
    "C06":[("pass_condition","required policies are deployed"),
           ("fail_condition","separate non-PASS exception")],
    "C07":[("pass_condition","quantified service capacity"),
           ("fail_condition","even if residual risk is accepted")],
    "C08":[("applicability_question","both IPv4 and IPv6")],
    "D01":[("pass_condition","Every in-scope public web or API"),
           ("fail_condition","public site content over plaintext HTTP")],
    "D02":[("pass_condition","API or service HTTP ingress is disabled"),
           ("fail_condition","API service processes plaintext HTTP")],
    "D05":[("required_evidence","Versioned TLS protocol standard")],
    "D06":[("required_evidence","Versioned cryptographic profile")],
    "D08":[("fail_condition","including passive media")],
    "E01":[("required_evidence","prohibited directives")],
    "E03":[("fail_condition","regardless of whether exploitability was demonstrated")],
    "E07":[("pass_condition","Every registered response body type")],
    "E09":[("fail_condition","separately as non-PASS exception")],
    "F03":[("fail_condition","Any identity outside")],
    "F05":[("fail_condition","regardless of immediate sensitive content")],
    "G02":[("pass_condition","documented lookback interval")],
    "G05":[("fail_condition","Any confirmed production content change")],
    "G06":[("pass_condition","explicit lookback window")],
    "H01":[("fail_condition","regardless of exception")],
    "H02":[("pass_condition","within the pinned remediation SLA"),
           ("fail_condition","accepted deferrals remain non-PASS")],
    "H03":[("fail_condition","signed exception")],
    "H04":[("fail_condition","accepted risk exception")],
    "H08":[("pass_condition","deployment identities network paths")],
    "I01":[("pass_condition","at least two independent factors"),
           ("pass_condition","phishing-resistant option")],
    "I02":[("pass_condition","versioned password policy")],
    "I03":[("pass_condition","Argon2id at least 19 MiB t2 p1")],
    "I04":[("pass_condition","Every inventoried login")],
    "I05":[("pass_condition","Every documented activation")],
    "I06":[("pass_condition","session type")],
    "I07":[("pass_condition","Every inventoried sensitive cookie")],
    "I08":[("pass_condition","AAL1 overall 30 days and idle 24 hours"),
           ("pass_condition","AAL2 overall 24 hours and idle 1 hour"),
           ("fail_condition","accepted deviations remain non-PASS")],
    "I09":[("pass_condition","every relevant server session")],
    "I10":[("pass_condition","reconciled inventory")],
    "J01":[("required_evidence","Complete deployed routes")],
    "J02":[("pass_condition","read write delete bulk")],
    "J03":[("required_evidence","Full effective role")],
    "J05":[("fail_condition","regardless of whether documented")],
    "J06":[("required_evidence","pinned per-role revocation SLA")],
    "K10":[("required_evidence","Complete input/source sink")],
    "L01":[("pass_condition","explicit public data/action justification")],
    "L03":[("fail_condition","even without a visible state change")],
    "L06":[("pass_condition","mandatory replay suppression or idempotent no-repeat")],
    "M02":[("required_evidence","Field-level")],
    "M06":[("required_evidence","scoped legal/owner attestation")],
    "N02":[("pass_condition","risk acceptance alone is not a technical PASS"),
           ("fail_condition","even when a dated risk exception")],
    "N03":[("pass_condition","this PASS covers planning only"),
           ("required_evidence","separate active EOL findings")],
    "N05":[("required_evidence","historical job logs build output container registries runtime secret mounts")],
    "N07":[("pass_condition","emergency change")],
    "O02":[("pass_condition","quantitative per-actor global rate")],
}


def main():
    errors=[]
    auth=json.loads((ROOT/"controls/r3-auth-benchmark-v1.json").read_text(encoding="utf-8"))
    baseline=auth.get("controls",{})
    if auth.get("status")!="proposed-WSB-benchmark-not-universal-standard":
        errors.append("Authentication benchmark incorrectly presented as universal standard")
    if baseline.get("I01",{}).get("minimum_auth_factors")!=2:
        errors.append("Administrator authentication benchmark must specify two distinct factors")
    hasher=next((x for x in baseline.get("I03",{}).get("acceptable_algorithms",[])
                 if x.get("algorithm")=="Argon2id"),{})
    if not (hasher.get("m_kib_min",0)>=19456 and hasher.get("t_min",0)>=2):
        errors.append("Argon2id benchmark below OWASP minimum")
    aal2=next((x for x in baseline.get("I08",{}).get("classes",[])
               if x.get("class")=="AAL2"),{})
    aal1=next((x for x in baseline.get("I08",{}).get("classes",[])
               if x.get("class")=="AAL1"),{})
    if not (0<aal1.get("overall_reauthentication_max_minutes",0)<=43200
            and 0<aal1.get("inactivity_max_minutes",0)<=1440):
        errors.append("Proposed AAL1 session bounds missing or over 30d/24h")
    if not (0<aal2.get("overall_reauthentication_max_minutes",0)<=1440
            and 0<aal2.get("inactivity_max_minutes",0)<=60):
        errors.append("Proposed AAL2 session timeouts exceed NIST guidance")
    for ident,checks in INVARIANTS.items():
        if ident not in RULES:
            errors.append(f"{ident}: control no longer found")
            continue
        for field,phrase in checks:
            if phrase not in RULES[ident][field]:
                errors.append(f"{ident}: expected '{phrase}' within {field}")
    for ident in ("J07","L06"):
        if RULES[ident]["source_basis"]["kind"]!="WSB_derived":
            errors.append(f"{ident}: WSB-derived origin must not become ASVS equivalent")
    for error in errors:
        print("FAIL",error)
    if errors:
        raise SystemExit(1)
    print(f"PASS: targeted semantic regression for {len(INVARIANTS)} controls and 2 source-origin checks")
    print("Limit: not equivalent to independent full rule evaluation or live website evidence")


if __name__=="__main__":
    main()
