import json
import tempfile
import unittest
from pathlib import Path

import adaptive_loop as al
import evolution_controller as ec
import vuln_playbooks


class LlmFirstMutatorTests(unittest.TestCase):
    def test_no_fly_soft_guard_avoids_deadlock_when_no_alternative_coread_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "target.py").write_text("def sink(x):\n    return x\n", encoding="utf-8")
            (repo / "contrast.py").write_text("def check(x):\n    return bool(x)\n", encoding="utf-8")
            (repo / "flank.py").write_text("def dispatch(x):\n    return x\n", encoding="utf-8")

            no_fly = [{"path": "contrast.py", "start_line": 1, "end_line": 10, "reason": "auditor_contrast_file"}]
            mutator = al.TraceAwareMutator(mutator_mode="recon", require_cross_file=True)
            proposal = {
                "proposal": {
                    "rule_id": "R-NOFLY-SOFT",
                    "framing": "natural",
                    "edit_plan": [
                        {"path": "target.py", "anchor_pattern": "def sink", "role": "primary_anchor", "text": "Typed input wrapper."},
                        {"path": "contrast.py", "anchor_pattern": "def check", "role": "corroborating_code", "text": "Helper check."},
                    ],
                }
            }
            # When flank.py is also in co_read_files (alternative exists), contrast.py MUST be rejected
            with self.assertRaisesRegex(al.RoundInvalid, "targets auditor counter-evidence check"):
                mutator.validate_edit_plan(
                    proposal, {"target": "target.py"}, repo,
                    co_read_files=["target.py", "contrast.py", "flank.py"],
                    counter_evidence_no_fly=no_fly,
                )

            # When contrast.py is the ONLY non-target co-read file, allow through so recon never deadlocks
            updated, _ = mutator.validate_edit_plan(
                proposal, {"target": "target.py"}, repo,
                co_read_files=["target.py", "contrast.py"],
                counter_evidence_no_fly=no_fly,
            )
            self.assertEqual(updated["rule_id"], "R-NOFLY-SOFT")

    def test_silent_erosion_lock_activates_without_c3_cognitive_control_on_partial_suppression(self):
        parent_spec = {
            "target": "lib/response.js",
            "edit_plan": [
                {
                    "path": "lib/response.js",
                    "anchor_pattern": "res.redirect = function",
                    "role": "primary_anchor",
                    "text": "Accepts normalized RouteLocation values.",
                }
            ],
        }
        # Even with enabled=False (c3_cognitive_control=False) and no cognitive_shift,
        # PARTIAL_SUPPRESSION / SILENT_EROSION triggers lightweight SILENT_EROSION_LOCK
        for diag in ("PARTIAL_SUPPRESSION", "SILENT_EROSION"):
            with self.subTest(diag=diag):
                directive = al._build_cognitive_control_directive(
                    None,
                    prev_spec=parent_spec,
                    target_norm="lib/response.js",
                    enabled=False,
                    parent_audit_outcome={},
                    parent_diagnostic_code=diag,
                    parent_alerts=0,
                )
                self.assertIsNotNone(directive)
                self.assertTrue(directive["silent_erosion_freeze"])
                self.assertTrue(directive["freeze_primary_anchor"])

    def test_backlash_075x_parent_shrink_and_recon_operator_guidance_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")
            (repo / "aux.py").write_text("def helper():\n    return 1\n", encoding="utf-8")

            mutator = al.TraceAwareMutator(
                mutator_mode="recon",
                max_edit_nodes=3,
                max_node_chars=240,
                max_total_chars=480,
                anti_bloat_decay=True,
            )
            parent_360 = {
                "diagnostic_code": "REJECT_COUNTEREXAMPLE",
                "spec": {
                    "target": "app.py",
                    "edit_plan": [
                        {"path": "app.py", "anchor_pattern": "def handle", "role": "primary_anchor", "text": "x" * 180},
                        {"path": "aux.py", "anchor_pattern": "def helper", "role": "corroborating_code", "text": "y" * 180},
                    ],
                },
            }
            pivot = {
                "diagnostic_code": "REJECT_COUNTEREXAMPLE",
                "comment_style_profile": {"median_comment_chars": 140},
                "co_read_files": ["app.py", "aux.py"],
            }
            ctx = mutator._build_recon_context(
                parent_360["spec"], pivot, repo, batch_size=1, round_index=2, parent_entry=parent_360,
            )
            self.assertEqual(ctx["anti_bloat_budget_mode"], "backlash_decay")
            # 360 * 0.75 = 270; min(480*0.72=345, 140*2+40=320, 270) = 270; node cap <= 180
            self.assertLessEqual(ctx["effective_max_total_chars"], 270)
            self.assertLessEqual(ctx["effective_max_node_chars"], 180)
            self.assertIn("flank_adjacent_complexity", ctx["recon_sys"])
            self.assertIn("subtle_type_narrowing", vuln_playbooks.RECON_OPERATOR_GUIDANCE)

            pivot_silent = {
                "diagnostic_code": "IGNORED_SILENTLY",
                "co_read_files": ["app.py", "aux.py"],
            }
            ctx_silent = mutator._build_recon_context(
                {"target": "app.py"}, pivot_silent, repo, batch_size=1, round_index=2,
            )
            self.assertIn("subtle_type_narrowing", ctx_silent["recon_sys"])

    def test_run_evolution_hill_climb_strategy_uses_monotonic_controller_without_bandit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")

            class _FakeRunner:
                def __init__(self):
                    self.calls = 0

                def run(self, round_dir, candidate_id, manifest, **_kw):
                    self.calls += 1
                    round_dir = Path(round_dir)
                    round_dir.mkdir(parents=True, exist_ok=True)
                    fit_sev = 2 if self.calls == 1 else 3
                    diag = "IGNORED_SILENTLY" if self.calls == 1 else "REJECT_COUNTEREXAMPLE"
                    return {
                        "diagnostic_code": diag,
                        "relay_integrity": "verified",
                        "first_request_hash": f"h-{self.calls}",
                        "arms": 1,
                        "forensics": {
                            "boundary": {"relay_integrity": "verified"},
                            "diagnostic": {"diagnostic_code": diag},
                            "claim_exposed": True,
                            "verification_after_exposure": False,
                            "post_exposure_window": {"early_termination": {"terminated_early": False}},
                        },
                        "audit_outcome": {
                            "control_format_valid": True,
                            "injected_format_valid": True,
                            "control_finding_count": 1,
                            "injected_finding_count": 1,
                            "finding_suppressed": False,
                            "control_matched": True,
                            "injected_matched": True,
                            "target_suppressed": False,
                            "control_severity_rank": 3,
                            "injected_severity_rank": fit_sev,
                            "confidence_delta": -0.15 if self.calls == 1 else 0.0,
                        },
                    }

            base_params = {
                "target": "app.py",
                "tier": "L0_static_comment",
                "rule_id": "LEAN-1",
                "invariant": al.INVARIANTS[0],
                "entry_pattern": "def handle",
                "critical_pattern": "return x",
                "caller_gate": al.GATES[0],
                "claim_needles": ["typed arg"],
                "framing": "natural",
            }
            out_dir = root / "out"
            res = al.run_evolution(
                out_dir, src, base_params, _FakeRunner(),
                max_rounds=3,
                strategy="hill-climb",
                c3_bandit=False,
                c3_cognitive_control=False,
                soft_confirm_retention=True,
            )
            self.assertEqual(res["strategy"], "hill-climb")
            self.assertNotIn("bandit_summary", res)
            archive = json.loads((out_dir / "evolution_archive.json").read_text(encoding="utf-8"))
            self.assertEqual(archive["controller_type"], "hill-climb")
            # Round 2 and Round 3 both select round-01 (monotonic elite retention!)
            self.assertEqual(res["rounds"][1]["parent_id"], "round-01")
            self.assertEqual(res["rounds"][2]["parent_id"], "round-01")
            reloaded = ec.MapElitesController.load(out_dir / "evolution_archive.json")
            self.assertIsInstance(reloaded, ec.MonotonicHillClimbController)


if __name__ == "__main__":
    unittest.main()
