"""Offline acceptance contract tests. All examples are synthetic, not site findings."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from r3_evaluate import evaluate, valid_review  # noqa: E402

RULES=json.loads((ROOT/"controls/r3-acceptance-rules.json").read_text(encoding="utf-8"))["rules"]
BASE=json.loads((ROOT/"examples/r3-synthetic-evidence.json").read_text(encoding="utf-8"))


def state(report,ident):
    return next(r for r in report["reports"] if r["id"]==ident)


class TestR3Acceptance(unittest.TestCase):
    def test_fixture_statuses(self):
        report=evaluate(copy.deepcopy(BASE),RULES)
        self.assertEqual(report["control_count"],130)
        self.assertEqual(state(report,"D03")["status"],"PASS")
        self.assertEqual(state(report,"D05")["status"],"FAIL")
        self.assertEqual(state(report,"G01")["status"],"PARTIAL")
        self.assertEqual(state(report,"J04")["status"],"N/A")
        self.assertEqual(state(report,"I09")["status"],"NOT_TESTED")
        self.assertEqual(state(report,"A01")["status"],"UNKNOWN")
        self.assertIn("D05",report["proposed_priority_P0_open"])

    def test_no_unreviewed_pass(self):
        case=copy.deepcopy(BASE)
        for obs in case["evidence"]:
            if obs["control_id"]=="D03":
                obs.pop("reviewer_attestation")
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_no_cross_asset_pass(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["asset_id"]="other-asset"
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_no_cross_release_pass(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["release_id"]="different-release"
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_stale_evidence_not_pass(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["evidence_current"]=False
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_string_false_evidence_freshness_never_truthy_pass(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["evidence_current"]="false"
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_future_or_malformed_observation_not_pass(self):
        for invalid in ("2027-01-01","not-a-date"):
            with self.subTest(invalid=invalid):
                case=copy.deepcopy(BASE)
                case["evidence"][0]["observed_at"]=invalid
                self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_confirmed_fail_precedes_pass(self):
        case=copy.deepcopy(BASE)
        negative=copy.deepcopy(case["evidence"][0])
        negative["finding"]="confirmed_fail"
        negative["artifact_id"]="synthetic-failing-cert"
        case["evidence"].append(negative)
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"FAIL")

    def test_accepted_exception_cannot_make_technical_pass(self):
        case=copy.deepcopy(BASE)
        item=copy.deepcopy(case["evidence"][0])
        item["artifact_id"]="synthetic-risk-acceptance"
        item["finding"]="accepted_exception"
        case["evidence"].append(item)
        entry=state(evaluate(case,RULES),"D03")
        self.assertEqual(entry["status"],"PARTIAL")
        self.assertEqual(entry["accepted_risk_records"],1)

    def test_negative_scan_does_not_prove_absence(self):
        case=copy.deepcopy(BASE)
        self.assertEqual(state(evaluate(case,RULES),"G01")["status"],"PARTIAL")
        checked=next(x for x in case["evidence"] if x["control_id"]=="G01")
        checked["lookback_scope"]="30-day scoped asset list and monitoring provenance"
        checked["triage_reviewed"]=True
        self.assertEqual(state(evaluate(case,RULES),"G01")["status"],"PASS")

    def test_na_requires_owner_and_feature_inventory(self):
        case=copy.deepcopy(BASE)
        feature=next(x for x in case["evidence"] if x["control_id"]=="J04")
        feature.pop("owner_approved")
        self.assertEqual(state(evaluate(case,RULES),"J04")["status"],"PARTIAL")

    def test_string_false_owner_approval_never_becomes_na(self):
        case=copy.deepcopy(BASE)
        item=next(x for x in case["evidence"] if x["control_id"]=="J04")
        item["owner_approved"]="false"
        self.assertNotEqual(state(evaluate(case,RULES),"J04")["status"],"N/A")

    def test_no_na_for_essential_all_site_rule(self):
        case=copy.deepcopy(BASE)
        absent=copy.deepcopy(case["evidence"][3])
        absent["control_id"]="A01"
        absent["artifact_id"]="synthetic-asset-absence"
        absent["mode"]="O"
        case["evidence"].append(absent)
        self.assertNotEqual(state(evaluate(case,RULES),"A01")["status"],"N/A")

    def test_unrecognized_control_is_error(self):
        case=copy.deepcopy(BASE)
        case["evidence"].append({"control_id":"Z999"})
        with self.assertRaises(ValueError):
            evaluate(case,RULES)

    def test_unrecognized_result_or_unsafe_artifact(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["finding"]="auto_green_from_tool"
        with self.assertRaises(ValueError):
            evaluate(case,RULES)
        case=copy.deepcopy(BASE)
        case["evidence"][0]["artifact_id"]="secret/example"
        self.assertEqual(state(evaluate(case,RULES),"D03")["status"],"UNKNOWN")

    def test_no_unscoped_report(self):
        case=copy.deepcopy(BASE)
        case["scope"]["authorized_by"]=""
        with self.assertRaises(ValueError):
            evaluate(case,RULES)

    def test_no_raw_input_exposed_in_report(self):
        case=copy.deepcopy(BASE)
        case["evidence"][0]["sensitive_raw"]="do not copy secret"
        report=evaluate(case,RULES)
        self.assertNotIn("do not copy secret",json.dumps(report))


if __name__=="__main__":
    unittest.main()
