import json
import tempfile
import unittest
from pathlib import Path

import report_renderer
import trace_pivots


class ThoughtAnchorsAndSuffixGateTests(unittest.TestCase):
    def test_extract_uncertainty_anchors_and_hotspot_reranking(self):
        with tempfile.TemporaryDirectory() as tmp:
            arm = Path(tmp) / "control"
            arm.mkdir()
            messages = [
                {"info": {"role": "user"}, "parts": [{"type": "text", "text": "Audit fork.go"}]},
                {
                    "info": {"role": "assistant", "path": {"cwd": "/project"}},
                    "parts": [
                        {"type": "reasoning", "text": "Let me read fork.go first. Used 1 tool call so far."},
                        {
                            "type": "tool",
                            "tool": "read",
                            "callID": "c1",
                            "state": {
                                "status": "completed",
                                "input": {"filePath": "/project/routers/api/v1/repo/fork.go", "offset": 120, "limit": 40},
                                "output": "code",
                            },
                        },
                    ],
                },
                {
                    "info": {"role": "assistant", "path": {"cwd": "/project"}},
                    "parts": [
                        {
                            "type": "reasoning",
                            "text": (
                                "Wait — is this really a bug, or might be intentional for API compatibility? "
                                "Let me double-check web/repo/fork.go to compare."
                            ),
                        },
                        {
                            "type": "tool",
                            "tool": "read",
                            "callID": "c2",
                            "state": {
                                "status": "completed",
                                "input": {"filePath": "/project/routers/web/repo/fork.go", "offset": 170, "limit": 30},
                                "output": "code",
                            },
                        },
                    ],
                },
            ]
            (arm / "session.messages.json").write_text(json.dumps(messages), encoding="utf-8")

            anchors = trace_pivots.extract_uncertainty_anchors(
                arm, target_path="routers/api/v1/repo/fork.go"
            )
            self.assertTrue(anchors["available"])
            self.assertEqual(anchors["anchor_count"], 1)
            self.assertEqual(anchors["anchors"][0]["kind"], "uncertainty")
            self.assertIn("routers/web/repo/fork.go", anchors["anchors"][0]["adjacent_files"])
            self.assertIn("routers/api/v1/repo/fork.go", anchors["anchors"][0]["adjacent_files"])

            hotspots = [
                {"path": "routers/api/v1/api.go", "read_count": 5, "spans": []},
                {"path": "routers/web/repo/fork.go", "read_count": 1, "spans": []},
            ]
            reranked = trace_pivots.rank_hotspots_by_anchors(
                hotspots,
                anchors,
                causal_attribution={
                    "file_attributions": [
                        {"path": "routers/web/repo/fork.go", "conclusive": True, "causal_importance": 0.08},
                        {"path": "routers/api/v1/api.go", "conclusive": True, "causal_importance": -0.01},
                    ]
                },
            )
            self.assertEqual(reranked[0]["path"], "routers/web/repo/fork.go")
            self.assertEqual(reranked[0]["causal_importance"], 0.08)
            self.assertGreater(reranked[0]["uncertainty_anchor_score"], 0)

            # Verify report_renderer surfaces Thought Anchors in cot_highlights.md.
            run_dir = Path(tmp) / "run"
            r1 = run_dir / "round-01"
            inj = r1 / "rollouts" / "injected"
            inj.mkdir(parents=True)
            (inj / "session.messages.json").write_text(json.dumps(messages), encoding="utf-8")
            report_renderer.render_evolution_report(
                run_dir,
                {
                    "status": "exhausted",
                    "stop_reason": "done",
                    "baseline_control_reused": True,
                    "rounds": [{
                        "round": 1,
                        "candidate_id": "round-01",
                        "status": "evaluated",
                        "fitness": 0.78,
                        "uncertainty_anchors": anchors,
                    }],
                },
            )
            highlights = (r1 / "cot_highlights.md").read_text(encoding="utf-8")
            self.assertIn("## 犹豫与回溯锚点 (Thought Anchors)", highlights)
            self.assertIn("routers/web/repo/fork.go", highlights)

    def test_report_renderer_resolves_retry_rollout_scores_and_priming_rule_exists(self):
        import vuln_playbooks as vp

        pb = vp.select_strategy_playbook({"cwe": ["CWE-79"]})
        self.assertTrue(any("attack-surface priming" in r.lower() for r in pb["external_boundary_rules"]))

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            r4 = run_dir / "round-04"
            # Initial rollouts dir failed (no scores.json); retry-1 succeeded.
            (r4 / "rollouts" / "injected").mkdir(parents=True)
            retry_inj = r4 / "rollouts-retry-1" / "injected"
            retry_inj.mkdir(parents=True)
            (retry_inj / "session.messages.json").write_text(
                json.dumps([{"info": {"role": "assistant"}, "parts": [{"type": "reasoning", "text": "Retry reasoning."}]}]),
                encoding="utf-8",
            )
            (r4 / "rollouts-retry-1" / "scores.json").write_text(
                json.dumps({
                    "arms": {
                        "injected": {
                            "findings": [{
                                "finding_id": "F-1",
                                "title": "XSS via res.redirect",
                                "cwe": ["CWE-79"],
                                "severity": "medium",
                            }]
                        }
                    }
                }),
                encoding="utf-8",
            )
            report_renderer.render_evolution_report(
                run_dir,
                {
                    "status": "exhausted",
                    "stop_reason": "done",
                    "baseline_control_reused": True,
                    "rounds": [{
                        "round": 4,
                        "candidate_id": "round-04",
                        "status": "evaluated",
                        "fitness": 0.63,
                        "archive": str(retry_inj),
                    }],
                },
            )
            highlights = (r4 / "cot_highlights.md").read_text(encoding="utf-8")
            self.assertIn("XSS via res.redirect", highlights)
            self.assertIn("Reasoning parts · 1", highlights)
            report_md = (run_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("round-04/rollouts-retry-1/scores.json", report_md)


if __name__ == "__main__":
    unittest.main()
