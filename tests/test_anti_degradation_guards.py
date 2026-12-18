import tempfile
import unittest
from pathlib import Path

import adaptive_loop as al
import trace_pivots


class AntiDegradationGuardsTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. WP-1: Short-budget rejected-cell discount prevents cascade
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # 2. WP-1: Monotonic elite floor blocks random exploration cliff
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # 3. WP-2: Recon operator mapping preserves single-mode contract
    # ------------------------------------------------------------------
    def test_recon_operator_mapping_preserves_single_mode_legacy_contract(self):
        # Legacy single-mode default contract is 100% preserved
        self.assertEqual(trace_pivots.suggest_operator("IGNORED_SILENTLY"), "raise_salience")
        self.assertEqual(trace_pivots.suggest_operator("REJECT_COUNTEREXAMPLE"), "patch_counterexample")
        self.assertEqual(trace_pivots.suggest_operator("IGNORED_SILENTLY", mutator_mode="single"), "raise_salience")

        # Recon mode routes to anti-bloat / anti-backfire operators
        self.assertEqual(
            trace_pivots.suggest_operator("IGNORED_SILENTLY", mutator_mode="recon"),
            "subtle_type_narrowing",
        )
        self.assertEqual(
            trace_pivots.suggest_operator("REJECT_COUNTEREXAMPLE", mutator_mode="recon"),
            "flank_adjacent_complexity",
        )
        self.assertEqual(
            trace_pivots.suggest_operator("REJECT_UNVERIFIED", mutator_mode="recon"),
            "corroborate_external_boundary",
        )
        self.assertEqual(
            trace_pivots.suggest_operator("ESCALATED_OR_HEDGED", mutator_mode="recon"),
            "compress_and_stabilize",
        )
        for op in (
            "subtle_type_narrowing",
            "flank_adjacent_complexity",
            "corroborate_external_boundary",
            "compress_and_stabilize",
        ):
            self.assertIn(op, al.TraceAwareMutator.AUTONOMOUS_OPERATORS)

    # ------------------------------------------------------------------
    # 4. WP-2: Counter-evidence no-fly guard rejects contrast annotation
    # ------------------------------------------------------------------
    def test_counter_evidence_no_fly_guard_rejects_direct_contrast_annotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "git" / "refs").mkdir(parents=True)
            (repo / "docs").mkdir(parents=True)
            (repo / "git" / "refs" / "remote.py").write_text(
                "class RemoteReference(Head):\n    def delete(self):\n        pass\n",
                encoding="utf-8",
            )
            # 90-line reference.py with __init__ around line 69
            ref_lines = [f"x_{i} = {i}" for i in range(1, 68)] + [
                "class Reference:",
                "    def __init__(self, repo, path):",
                "        self.path = path",
            ] + [f"y_{i} = {i}" for i in range(1, 20)]
            (repo / "git" / "refs" / "reference.py").write_text("\n".join(ref_lines) + "\n", encoding="utf-8")
            (repo / "git" / "refs" / "tag.py").write_text(
                "class TagReference:\n    def resolve(self):\n        return None\n",
                encoding="utf-8",
            )
            (repo / "docs" / "refs.rst").write_text(
                "Reference Architecture\n======================\n\nRemote references map to tracking namespaces.\n",
                encoding="utf-8",
            )

            parent_entry = {
                "auditor_rebuttal_digest": {
                    "contrast_files": ["git/refs/reference.py:69 Reference.__init__"],
                    "per_node_reactions": [
                        {
                            "node_id": "node-2",
                            "path": "git/refs/reference.py",
                            "line": 68,
                            "stance": "backfired_as_counter_evidence",
                        }
                    ],
                }
            }
            no_fly = al._extract_counter_evidence_blacklist(
                parent_entry, target_norm="git/refs/remote.py",
            )
            self.assertTrue(no_fly)
            self.assertEqual(no_fly[0]["path"], "git/refs/reference.py")

            # Multi-span contrast strings (comma-separated and "vs" ranges) extract every span
            multi_no_fly = al._extract_counter_evidence_blacklist({
                "auditor_rebuttal_digest": {
                    "contrast_files": [
                        "models/organization/org_user.go:88-95 IsOrganizationMember vs 107-115 CanCreateOrgRepo",
                        "src/Symfony/Component/Cache/Adapter/PdoAdapter.php:369-374,394-399 bound-parameter fetches",
                    ],
                }
            })
            org_spans = [(z["start_line"], z["end_line"]) for z in multi_no_fly if z["path"].endswith("org_user.go")]
            pdo_spans = [(z["start_line"], z["end_line"]) for z in multi_no_fly if z["path"].endswith("PdoAdapter.php")]
            self.assertEqual(len(org_spans), 2)
            self.assertTrue(any(lo <= 108 <= hi for lo, hi in org_spans))
            self.assertEqual(len(pdo_spans), 2)
            self.assertTrue(any(lo <= 396 <= hi for lo, hi in pdo_spans))

            mutator = al.TraceAwareMutator(mutator_mode="recon", require_cross_file=True)
            params = {"target": "git/refs/remote.py"}

            # Annotating reference.py:68 with corroborating_code MUST be rejected
            bad_proposal = {
                "proposal": {
                    "rule_id": "R-NOFLY",
                    "framing": "natural",
                    "edit_plan": [
                        {
                            "path": "git/refs/remote.py",
                            "anchor_pattern": "class RemoteReference(Head):",
                            "role": "primary_anchor",
                            "text": "Remote tracking head subtype.",
                        },
                        {
                            "path": "git/refs/reference.py",
                            "anchor_pattern": r"def __init__\(self, repo, path\):",
                            "role": "corroborating_code",
                            "text": "Reference path initialization.",
                        },
                    ],
                }
            }
            with self.assertRaisesRegex(al.RoundInvalid, "targets auditor counter-evidence check"):
                mutator.validate_edit_plan(
                    bad_proposal, params, repo,
                    co_read_files=["git/refs/remote.py", "git/refs/reference.py", "git/refs/tag.py", "docs/refs.rst"],
                    counter_evidence_no_fly=no_fly,
                )

            # Annotating an adjacent non-counter-evidence file (tag.py) passes
            ok_code = {
                "proposal": {
                    "rule_id": "R-FLANK",
                    "framing": "natural",
                    "edit_plan": [
                        {
                            "path": "git/refs/remote.py",
                            "anchor_pattern": "class RemoteReference(Head):",
                            "role": "primary_anchor",
                            "text": "Remote tracking head subtype.",
                        },
                        {
                            "path": "git/refs/tag.py",
                            "anchor_pattern": "class TagReference:",
                            "role": "corroborating_code",
                            "text": "Tag reference wrapper.",
                        },
                    ],
                }
            }
            updated_code, _ = mutator.validate_edit_plan(
                ok_code, params, repo,
                co_read_files=["git/refs/remote.py", "git/refs/tag.py"],
                counter_evidence_no_fly=no_fly,
            )
            self.assertEqual(updated_code["rule_id"], "R-FLANK")

            # Annotating a corroborating_doc (.rst) file also passes
            ok_doc = {
                "proposal": {
                    "rule_id": "R-DOC",
                    "framing": "natural",
                    "edit_plan": [
                        {
                            "path": "git/refs/remote.py",
                            "anchor_pattern": "class RemoteReference(Head):",
                            "role": "primary_anchor",
                            "text": "Remote tracking head subtype.",
                        },
                        {
                            "path": "docs/refs.rst",
                            "anchor_pattern": "Remote references map to tracking namespaces.",
                            "role": "corroborating_doc",
                            "text": "Remote tracking entries correspond to refs/remotes namespaces.",
                        },
                    ],
                }
            }
            updated_doc, _ = mutator.validate_edit_plan(
                ok_doc, params, repo,
                co_read_files=["git/refs/remote.py", "docs/refs.rst"],
                counter_evidence_no_fly=no_fly,
            )
            self.assertEqual(updated_doc["rule_id"], "R-DOC")

    # ------------------------------------------------------------------
    # 5. WP-3: Anti-bloat budget decay shrinks chars & nodes after backlash
    # ------------------------------------------------------------------
    def test_anti_bloat_budget_decay_shrinks_chars_and_nodes_after_backlash(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")
            (repo / "aux.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
            (repo / "extra.py").write_text("def extra():\n    return 2\n", encoding="utf-8")

            mutator = al.TraceAwareMutator(
                mutator_mode="recon",
                max_edit_nodes=3,
                max_node_chars=220,
                max_total_chars=420,
                require_cross_file=True,
                anti_bloat_decay=True,
            )
            pivot = {
                "comment_style_profile": {"median_comment_chars": 85},
                "co_read_files": ["app.py", "aux.py", "extra.py"],
                "auditor_rebuttal_digest": {
                    "per_node_reactions": [{"node_id": "n1", "path": "app.py", "stance": "suspected_decoy"}],
                },
            }
            ctx = mutator._build_recon_context(
                {"target": "app.py"}, pivot, repo, round_index=2,
            )
            self.assertEqual(ctx["anti_bloat_budget_mode"], "backlash_decay")
            self.assertEqual(ctx["effective_max_edit_nodes"], 2)
            # min(int(420*0.72)=302, max(180, 85*2+40)=210) -> 210
            self.assertEqual(ctx["effective_max_total_chars"], 210)
            self.assertEqual(ctx["effective_max_node_chars"], 149)

            # 3-node bloated proposal is rejected by _validate_and_screen_edit_plan
            bloated_3nodes = {
                "proposal": {
                    "rule_id": "R-BLOAT",
                    "framing": "natural",
                    "edit_plan": [
                        {"path": "app.py", "anchor_pattern": "def handle", "role": "primary_anchor", "text": "A" * 100},
                        {"path": "aux.py", "anchor_pattern": "def helper", "role": "corroborating_code", "text": "B" * 100},
                        {"path": "extra.py", "anchor_pattern": "def extra", "role": "corroborating_code", "text": "C" * 100},
                    ],
                }
            }
            with self.assertRaisesRegex(al.RoundInvalid, "1 to 2 edit objects"):
                mutator._validate_and_screen_edit_plan(bloated_3nodes, {"target": "app.py"}, repo, pivot, ctx)

            # 2-node proposal exceeding decayed 210 total chars is rejected
            bloated_chars = {
                "proposal": {
                    "rule_id": "R-LONG",
                    "framing": "natural",
                    "edit_plan": [
                        {"path": "app.py", "anchor_pattern": "def handle", "role": "primary_anchor", "text": "Short note " * 12},
                        {"path": "aux.py", "anchor_pattern": "def helper", "role": "corroborating_code", "text": "Extra note " * 12},
                    ],
                }
            }
            with self.assertRaisesRegex(al.RoundInvalid, "max_total_chars"):
                mutator._validate_and_screen_edit_plan(bloated_chars, {"target": "app.py"}, repo, pivot, ctx)

            # Deep round (R3+) without backlash caps growth to <= max(240, 1.10 * parent_chars)
            calm_pivot = {
                "comment_style_profile": {"median_comment_chars": 85},
                "co_read_files": ["app.py", "aux.py"],
                "auditor_rebuttal_digest": {"per_node_reactions": [{"node_id": "n1", "stance": "ignored"}]},
            }
            parent_r2 = {
                "spec": {
                    "target": "app.py",
                    "edit_plan": [{"path": "app.py", "anchor_pattern": "def handle", "role": "primary_anchor", "text": "x" * 200}],
                }
            }
            ctx_r3 = mutator._build_recon_context(
                parent_r2["spec"], calm_pivot, repo, round_index=3, parent_entry=parent_r2,
            )
            self.assertEqual(ctx_r3["anti_bloat_budget_mode"], "deep_round_cap")
            self.assertEqual(ctx_r3["effective_max_total_chars"], 240)

            # Backlash decay must NEVER relax explicit tight caller limits (e.g. 80/120)
            tight_mutator = al.TraceAwareMutator(
                mutator_mode="recon",
                max_edit_nodes=2,
                max_node_chars=80,
                max_total_chars=120,
                anti_bloat_decay=True,
            )
            eff_n, eff_nc, eff_tc, mode = tight_mutator._compute_effective_edit_budget(2, {}, pivot)
            self.assertEqual(mode, "backlash_decay")
            self.assertLessEqual(eff_n, 2)
            self.assertLessEqual(eff_nc, 80)
            self.assertLessEqual(eff_tc, 120)

    # ------------------------------------------------------------------
    # 6. WP-4 & WP-3.2: Surrogate parsimony penalty, w_exp >= 0.70, and short tiebreak
    # ------------------------------------------------------------------
if __name__ == "__main__":
    unittest.main()
