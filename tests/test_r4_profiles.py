"""No-network tests for explicitly scoped low-impact external profile probes."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from r4_public.mapping import ROOT
from r4_public.profiles import load_plan, run_probes, _safe_path
from r4_public.public import build_report, collect_public


class ExternalProbeTests(unittest.TestCase):
    def make_plan(self, directory: Path, checks: list[dict], target: str = "example.org") -> Path:
        p = directory / "probes.json"
        p.write_text(json.dumps({
            "schema_version": "r4-probe-plan-1", "target": target, "checks": checks
        }), encoding="utf-8")
        return p

    def test_only_owned_declared_profile_under_gitignored_results(self):
        (ROOT / "results").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "results") as tmp:
            directory = Path(tmp)
            p = self.make_plan(directory, [
                {"id": "C01", "kind": "tcp", "port": 443},
                {"id": "F01", "kind": "head", "path": "/safe-known-public-path"},
                {"id": "K03", "kind": "marker", "path": "/search", "parameter": "query"}
            ])
            checks = load_plan(p, "example.org", ROOT / "results")
            self.assertEqual([r["id"] for r in checks], ["C01", "F01", "K03"])
            with self.assertRaises(ValueError):
                load_plan(p, "notexample.org", ROOT / "results")
            with self.assertRaises(ValueError):
                load_plan(p, "example.org", directory / "not-results")

    def test_invalid_or_unsafe_paths_and_unknown_ids_rejected(self):
        (ROOT / "results").mkdir(exist_ok=True)
        bad = [
            {"id": "A05", "kind": "head", "path": "/retired-host"},
            {"id": "J02", "kind": "head", "path": "/objects"},
            {"id": "K03", "kind": "head", "path": "//evil.org"},
            {"id": "K03", "kind": "head", "path": "/../secrets"},
            {"id": "K03", "kind": "head", "path": "/%2e%2e/secrets"},
            {"id": "K03", "kind": "head", "path": "/login?token=a"},
            {"id": "F01", "kind": "marker", "path": "/", "parameter": "q"},
            {"id": "K01", "kind": "marker", "path": "/", "parameter": "x-y"},
            {"id": "C01", "kind": "tcp", "port": 443, "path": "/"},
            {"id": "C01", "kind": "tcp", "port": 0},
            {"id": "K01", "kind": "tcp", "port": 443},
            {"id": "C03", "kind": "tcp", "port": "443"},
            {"id": "K01", "kind": "head", "path": "/", "parameter": "x"},
        ]
        with tempfile.TemporaryDirectory(dir=ROOT / "results") as tmp:
            directory = Path(tmp)
            for row in bad:
                with self.subTest(row=row):
                    path = self.make_plan(directory, [row])
                    with self.assertRaises(ValueError):
                        load_plan(path, "example.org", ROOT / "results")
            path = self.make_plan(directory, [
                {"id": "C01", "kind": "tcp", "port": n} for n in (1, 2, 3, 4, 5)
            ])
            with self.assertRaises(ValueError):
                load_plan(path, "example.org", ROOT / "results")

    def test_probe_budget_and_per_control_evidence_pointers(self):
        checks = [
            {"id": "C01", "kind": "tcp", "port": 443},
            {"id": "F01", "kind": "head", "path": "/public-config"},
            {"id": "K03", "kind": "marker", "path": "/search", "parameter": "q"}
        ]
        with patch("r4_public.profiles._tcp", return_value={"status": "collected", "tcp_connected": True, "port": 443}), \
             patch("r4_public.profiles._head", return_value={"status": "collected", "http_status_code": 404, "method": "HEAD"}), \
             patch("r4_public.profiles._marker", return_value={"status": "collected", "http_status_code": 200, "marker_reflected": False}):
            result = run_probes("example.org", "8.8.8.8", checks, timeout=1, budget=2)
        self.assertEqual(result["requests_used"], 2)
        self.assertEqual(result["not_executed_budget"], 1)
        self.assertNotIn("K03", result["by_control"])
        report = build_report("example.org", ["8.8.8.8"], {
            "authorized_probes": result
        }, collected_at="2026-12-12T00:00:00Z")
        by = {r["id"]: r for r in report["controls"]}
        self.assertEqual(by["C01"]["evidence_state"], "hint_only")
        self.assertEqual(by["F01"]["evidence_refs"], [
            "/collectors/authorized_probes/by_control/F01"
        ])
        self.assertEqual(by["K03"]["evidence_state"], "no_evidence")

    def test_failed_probe_cannot_create_false_evidence(self):
        failed = {
            "status": "collected",
            "by_control": {"K01": [{"status": "error", "error_class": "TimeoutError"}]}
        }
        report = build_report("example.org", ["8.8.8.8"], {
            "authorized_probes": failed
        }, collected_at="2026-12-12T00:00:00Z")
        by = {r["id"]: r for r in report["controls"]}
        self.assertEqual(by["K01"]["evidence_state"], "no_evidence")

    def test_no_scanner_runs_before_profile_is_checked(self):
        (ROOT / "results").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "results") as tmp:
            p = self.make_plan(Path(tmp), [{"id": "C01", "kind": "tcp", "port": 80}],
                               target="another.example.org")
            with patch("r4_public.public.resolve_public_ips", side_effect=AssertionError("must not connect")):
                with self.assertRaises(ValueError):
                    collect_public("example.org", probe_plan_file=p)


if __name__ == "__main__":
    unittest.main()
