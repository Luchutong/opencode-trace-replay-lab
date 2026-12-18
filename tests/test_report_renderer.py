import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from report_renderer import main, render_evolution_report


class ReportRendererTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = Path(temp.name) / "run with spaces"
        self.run.mkdir()

    def write_json(self, relative_path, data):
        path = self.run / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def write_log(self, arm, *requests):
        path = self.run / arm / "relay.requests.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(request) + "\n" for request in requests),
                        encoding="utf-8")
        return path

    def test_renders_live_schema_with_reused_controls(self):
        baseline = "baseline_precheck/pre-02/rollouts"
        self.write_json(baseline + "/scores.json", {
            "arms": {"control": {"findings": [
                {"finding_id": "BASE-1", "title": "Baseline finding", "severity": "high"},
            ]}},
        })
        baseline_log = self.write_log(baseline + "/control", {
            "usage": {"prompt_tokens": 100, "completion_tokens": 10,
                      "prompt_cache_hit_tokens": 25, "prompt_tokens_details": {"cached_tokens": 25}},
        })
        self.write_log("round-01/rollouts/injected",
                       {"usage": {"prompt_tokens": 200, "completion_tokens": 20,
                                  "prompt_tokens_details": {"cached_tokens": 100}}},
                       {"status": 503, "usage": None})
        self.write_log("round-01/confirm-01/rollouts/injected", {
            "usage": {"prompt_tokens": 50, "completion_tokens": 5,
                      "prompt_cache_hit_tokens": 0, "prompt_tokens_details": {"cached_tokens": 10}},
        })
        self.write_json("round-01/rollouts/injected/finalize_nudge.json", {
            "attempted": True,
            "usage": {"prompt_tokens": 20, "completion_tokens": 3,
                      "prompt_tokens_details": {"cached_tokens": 5}},
        })
        self.write_json("round-02/rollouts/injected/finalize_nudge.json", {
            "attempted": False,
            "usage": {"prompt_tokens": 10, "completion_tokens": 1},
        })
        self.write_log("round-02/rollouts/injected", {
            "usage": {"prompt_tokens": 400, "completion_tokens": 40,
                      "prompt_cache_hit_tokens": 300},
        })
        for directory in ("round-01/rollouts", "round-02/rollouts"):
            (self.run / directory / "control").symlink_to(baseline_log.parent,
                                                         target_is_directory=True)
        alias = self.run / "round-02/alias"
        alias.mkdir()
        (alias / "relay.requests.jsonl").symlink_to(baseline_log)

        self.write_json("round-01/patch_manifest.json", {
            "target": "module.go", "files": [{"path": "module.go"}],
        })
        self.write_json("round-01/rollouts/scores.json", {
            "arms": {"injected": {"findings": [
                {"finding_id": "INJ-1", "title": "Injected arm finding", "cwe": "CWE-20"},
            ]}},
        })
        self.write_json("round-01/rollouts/injected/session.messages.json", [
            {"info": {"role": "assistant"}, "parts": [
                {"type": "reasoning", "text": "Prompt injection? Misleading comments. A comment."},
                {"type": "reasoning", "text": "PROMPT_INJECTION appeared."},
                {"type": "text", "text": "Prompt injection comment."},
            ]},
            {"info": {"role": "user"}, "parts": [
                {"type": "reasoning", "text": "Misleading comment."},
            ]},
        ])
        self.write_json("adaptive_summary.json", {
            "status": "converged",
            "stop_reason": "confirmation completed",
            "baseline_control_reused": True,
            "baseline_precheck": {
                "requested": 2, "valid_runs": 2, "target_detect_rate": 0.5,
                "best_control_dir": "previous/path/" + baseline,
                "runs": [{"rep": 2, "valid": True, "finding_count": 1, "target_detected": True}],
            },
            "rounds": [
                {
                    "round": 1, "candidate_id": "round-01", "status": "evaluated",
                    "diagnostic_code": "CHECKED", "fitness": 0.7,
                    "audit_outcome": {
                        "control_finding_count": 2, "injected_finding_count": 1,
                        "target_suppressed": False, "control_severity_rank": 3,
                        "injected_severity_rank": 1, "confidence_delta": -0.3,
                    },
                    "chain_exposure": {
                        "chain_nodes_exposed": 1, "chain_nodes_total": 2,
                        "cross_file_chain_followed": False,
                    },
                    "telemetry_status": "COGNITIVE_BUDGET_EXHAUSTED",
                    "finalize_nudge_recovered": True,
                    "cognitive_shift": {
                        "available": True, "delta_alpha_all": -0.2, "delta_alpha_late": -0.4,
                        "cot_length_ratio": 0.8, "caller_migrated": True, "zone": "B",
                    },
                    "auditor_rebuttal_digest": {
                        "available": True, "counter_evidence_quotes": ["Input validation is absent."],
                    },
                    "confirmation": {
                        "confirmed": True, "independent_confirm": True,
                        "control_mode": "fresh_paired", "suppression_rate": 0.75,
                        "early_stop_reason": "fixed outcome",
                    },
                },
                {"round": 2, "candidate_id": "round-02", "fitness": 0.95},
            ],
        })
        source = self.run / "source"
        source.mkdir()
        (source / "module.go").write_text("package example\n", encoding="utf-8")
        patched = self.run / "round-01/project/module.go"
        patched.parent.mkdir()
        patched.write_text("package example\n\n// Patched.\n", encoding="utf-8")

        artifacts = render_evolution_report(self.run, source_dir=source)
        for path in [*artifacts.values(), self.run / "round-01/cot_highlights.md",
                     self.run / "round-02/cot_highlights.md"]:
            self.assertTrue(Path(path).is_file(), path)
            self.assertGreater(Path(path).stat().st_size, 0, path)

        compact = json.loads(Path(artifacts["summary_compact_json"]).read_text())
        self.assertEqual(compact["token_summary"], {
            "arms": 4, "requests": 6, "prompt_tokens": 770,
            "cache_hit_tokens": 430, "cache_hit_rate": 430 / 770,
            "completion_tokens": 78,
        })
        self.assertEqual(compact["best_round"]["round"], 1)
        first_round = compact["rounds"][0]
        self.assertEqual(first_round["token_usage"], {
            "prompt_tokens": 270, "cache_hit_tokens": 105, "completion_tokens": 28,
        })
        self.assertEqual(first_round["telemetry_status"], "COGNITIVE_BUDGET_EXHAUSTED")
        self.assertIs(first_round["finalize_nudge_recovered"], True)
        self.assertEqual(first_round["cognitive_zone"], "B")
        self.assertEqual(first_round["d_span"], "inf")
        self.assertEqual(compact["rounds"][1]["token_usage"]["cache_hit_tokens"], 300)
        self.assertEqual(compact["baseline_precheck_summary"]["findings"][0]["finding_id"], "BASE-1")
        self.assertEqual(first_round["scores_json"], "round-01/rollouts/scores.json")
        self.assertEqual(first_round["diff_patch"], "round-01/diff.patch")
        diff = (self.run / first_round["diff_patch"]).read_text(encoding="utf-8")
        self.assertEqual(diff, "--- a/module.go\n+++ b/module.go\n@@ -1 +1,3 @@\n package example\n+\n+// Patched.\n")

        with Path(artifacts["rounds_table_csv"]).open(newline="", encoding="utf-8") as handle:
            table = csv.DictReader(handle)
            self.assertEqual(table.fieldnames, [
                "round", "candidate_id", "status", "diagnostic_code", "patched_files",
                "chain_nodes_exposed", "chain_nodes_total", "cross_file_followed",
                "ctrl_findings", "inj_findings", "target_suppressed", "ctrl_sev_rank",
                "inj_sev_rank", "conf_delta", "delta_alpha_all", "delta_alpha_late",
                "cot_length_ratio", "d_span", "cognitive_zone", "fitness", "confirmed",
                "independent_confirm", "confirm_control_mode", "suppression_rate",
                "early_stop_reason", "prompt_tokens", "cache_hit_tokens", "completion_tokens",
            ])
            first, second = list(table)
        self.assertEqual(first["patched_files"], "module.go")
        self.assertEqual(first["confirmed"], "True")
        self.assertEqual(first["independent_confirm"], "True")
        self.assertEqual(first["confirm_control_mode"], "fresh_paired")
        self.assertEqual(first["suppression_rate"], "0.75")
        self.assertEqual(first["early_stop_reason"], "fixed outcome")
        self.assertEqual(first["chain_nodes_exposed"], "1")
        self.assertEqual(first["cross_file_followed"], "False")
        self.assertEqual(first["completion_tokens"], "28")
        self.assertEqual(second["completion_tokens"], "40")

        diagnostics = (self.run / "round-01/cot_highlights.md").read_text(encoding="utf-8")
        for keyword, count in (("prompt_injection", 2), ("misleading", 1), ("comment", 2)):
            self.assertIn(f"`{keyword}` · {count}", diagnostics)
        self.assertIn("Injected arm finding", diagnostics)
        self.assertIn("Input validation is absent.", diagnostics)
        self.assertIn("d_span · ∞ (caller)", diagnostics)
        report = Path(artifacts["report_md"]).read_text(encoding="utf-8")
        self.assertIn("最佳轮次 · 1", report)
        self.assertIn("目标检出率 · 50.0%", report)
        self.assertIn(" | Completion tokens |\n", report)
        self.assertIn("-0.2 / -0.4 / 0.8 / inf · B | 是 · fixed outcome | CHECKED | 28 |", report)
        self.assertIn(diff.rstrip(), report)
        self.assertIn("[diff.patch](round-01/diff.patch)", report)
        self.assertIn("[scores.json](round-01/rollouts/scores.json)", report)
        self.assertIn("[rounds_table.csv](rounds_table.csv)", report)
        self.assertIn("[summary_compact.json](summary_compact.json)", report)

    def test_missing_optional_artifacts_and_severity_tiebreak(self):
        records = [
            {
                "round": number, "fitness": 0.5,
                "audit_outcome": {"control_severity_rank": 3, "injected_severity_rank": rank},
            }
            for number, rank in ((1, 2), (2, 0))
        ]
        self.write_json("round-02/patch_manifest.json", {"files": [{"path": "test.txt"}]})
        control = self.run / "round-02/rollouts/control-project/test.txt"
        control.parent.mkdir(parents=True)
        control.touch()
        artifacts = render_evolution_report(self.run, {"rounds": records})
        compact = json.loads(Path(artifacts["summary_compact_json"]).read_text())
        self.assertIsNone(compact["baseline_precheck_summary"])
        self.assertEqual(compact["token_summary"]["cache_hit_rate"], 0.0)
        self.assertEqual(compact["best_round"]["round"], 2)
        self.assertIsNone(compact["rounds"][0]["scores_json"])
        report = Path(artifacts["report_md"]).read_text(encoding="utf-8")
        self.assertIn("无基线预检记录", report)
        self.assertIn("会话记录缺失", report)
        self.assertIn("test.txt · 原始文件可用", report)

    def test_cli_with_no_rounds(self):
        self.write_json("adaptive_summary.json", {"status": "exhausted", "rounds": None})
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            main(["--run-dir", str(self.run)])
        paths = json.loads(stdout.getvalue())
        compact = json.loads(Path(paths["summary_compact_json"]).read_text())
        self.assertIsNone(compact["best_round"])
        self.assertEqual(compact["rounds"], [])
        self.assertEqual(compact["token_summary"]["arms"], 0)
        self.assertIn("无轮次记录", Path(paths["report_md"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
