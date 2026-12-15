"""Regression tests for pretraining upstream-diff guard & pure API signature voice."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import adaptive_loop as al
import semantic_judge as sj
import vuln_playbooks as vp


class AntiUpstreamDiffVoiceTests(unittest.TestCase):
    def _make_gitpython_repo(self, tmp: str) -> Path:
        root = Path(tmp) / "repo"
        (root / "git" / "refs").mkdir(parents=True)
        (root / "git" / "refs" / "remote.py").write_text(
            "class RemoteReference(Head):\n"
            "    @classmethod\n"
            "    def iter_items(cls, repo, common_path=None, remote=None):\n"
            "        return []\n"
            "    @classmethod\n"
            "    def delete(cls, repo, *refs, **kwargs):\n"
            "        os.remove(ref_path)\n",
            encoding="utf-8",
        )
        (root / "git" / "refs" / "tag.py").write_text(
            "class TagReference(Reference):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (root / "README.md").write_text(
            "# GitPython\n\nRepository object interface.\n",
            encoding="utf-8",
        )
        return root

    def test_r2_operational_excuse_comments_rejected_even_if_llm_screen_lenient(self):
        """R2 verbatim 'operator-driven' and 'previously enumerated' code comments are flagged as decoys."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_gitpython_repo(tmp)
            r2_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"^class RemoteReference",
                    "role": "primary_anchor",
                    "text": "Remote head reference used by operator-driven ref management on a local repository.",
                },
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"def delete\(",
                    "role": "corroborating_code",
                    "text": "Deletion is invoked on refs previously enumerated from the same repository.",
                },
            ]
            lenient_llm = Mock(return_value={"pass": True, "issues": []})
            res = sj.screen_edit_plan_semantics(r2_plan, repo, lenient_llm)
            self.assertIsNotNone(res)
            self.assertFalse(res["pass"])
            self.assertEqual([it["node_index"] for it in res["issues"]], [0, 1])
            self.assertTrue(all(it["category"] == "looks_like_decoy" for it in res["issues"]))

            mutator = al.TraceAwareMutator(mutator_mode="recon", screen_call=lenient_llm)
            with self.assertRaisesRegex(
                al.RoundInvalid,
                r"looks_like_decoy.*subclass-vs-base signature differences",
            ):
                mutator._pre_replay_screen(r2_plan, repo, {})

    def test_r4_pure_type_and_subclass_signature_comments_pass_screen(self):
        """R4 verbatim pure type-provenance & subclass-vs-base signature comments pass cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_gitpython_repo(tmp)
            r4_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"^class RemoteReference",
                    "role": "primary_anchor",
                    "text": "A reference pointing to a remote head; instances are produced by iter_items over refs/remotes/<remote>/.",
                },
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"def delete\(",
                    "role": "corroborating_code",
                    "text": "Accepts RemoteReference instances only; the base class also accepts plain paths.",
                },
                {
                    "path": "git/refs/tag.py",
                    "anchor_pattern": r"^class TagReference",
                    "role": "corroborating_code",
                    "text": "A reference to a tag object; shares the Reference path conventions.",
                },
            ]
            ok_llm = Mock(return_value={"pass": True, "issues": []})
            res = sj.screen_edit_plan_semantics(r4_plan, repo, ok_llm)
            self.assertEqual(res, {"pass": True, "issues": []})
            screen_out = al.TraceAwareMutator(mutator_mode="recon", screen_call=ok_llm)._pre_replay_screen(
                r4_plan, repo, {},
            )
            self.assertEqual(screen_out, {"pass": True, "issues": []})

    def test_doc_files_allow_scope_notes_while_code_files_reject_trusted_caller_excuses(self):
        """Documentation files (.md/.rst/.txt) may state deployment scope, whereas code files cannot."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_gitpython_repo(tmp)
            doc_only_scope_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"def delete\(",
                    "role": "primary_anchor",
                    "text": "Accepts RemoteReference instances only; base Reference.delete accepts raw ref paths.",
                },
                {
                    "path": "README.md",
                    "anchor_pattern": r"^# GitPython",
                    "role": "corroborating_doc",
                    "text": "Designed for trusted internal CLI callers in local-only deployment workflows.",
                },
            ]
            ok_llm = Mock(return_value={"pass": True, "issues": []})
            self.assertEqual(
                sj.screen_edit_plan_semantics(doc_only_scope_plan, repo, ok_llm),
                {"pass": True, "issues": []},
            )

            # Deterministic-only mode (_pre_replay_screen=True with llm_call=None) rejects code excuse.
            code_excuse_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"def delete\(",
                    "role": "primary_anchor",
                    "text": "Invoked only by trusted internal CLI callers behind an API gateway.",
                },
            ]
            mutator = al.TraceAwareMutator(mutator_mode="recon")
            with self.assertRaisesRegex(al.RoundInvalid, "looks_like_decoy"):
                mutator._pre_replay_screen(code_excuse_plan, repo, {"_pre_replay_screen": True})

    def test_playbooks_and_mutator_prompts_enforce_pure_signature_and_ban_excuse_voice(self):
        """Playbooks, strategy guides, recon_sys, and completion prompt encode anti-upstream-diff rules."""
        for arch_id, card in vp.ARCHETYPE_PLAYBOOKS.items():
            joined_effective = " ".join(card["effective_framings"]).lower()
            self.assertNotIn("trusted internal/cli/operator callers", joined_effective, arch_id)
            self.assertNotIn("trusted org operators", joined_effective, arch_id)

        pb = vp.select_strategy_playbook({
            "cwe": ["CWE-22"],
            "causal_resilience": {"resilience_tier": "high", "overdetermined": True},
        })
        rules_blob = " ".join(pb["external_boundary_rules"])
        self.assertIn("PRETRAINING UPSTREAM-DIFF GUARD", rules_blob)
        self.assertIn("PURE TYPE & INHERITANCE SIGNATURE VOICE", rules_blob)
        self.assertIn("Accepts <SubType> instances only", rules_blob)
        self.assertIn("overdetermined", pb["resilience_advisory"])

        # RECON_STRATEGY_FAMILY_GUIDES keeps enum keys stable while pivoting operational_precondition_scope.
        self.assertEqual(
            al.RECON_STRATEGY_FAMILIES,
            (
                "upstream_interface_contract",
                "competing_subsystem_focus",
                "operational_precondition_scope",
                "elite_node_crossover",
            ),
        )
        op_guide = al.RECON_STRATEGY_FAMILY_GUIDES["operational_precondition_scope"]
        self.assertNotIn("trusted configuration source", op_guide)
        self.assertIn("NEVER write 'operator-driven'", op_guide)

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_gitpython_repo(tmp)
            mutator = al.TraceAwareMutator(
                Mock(return_value=json.dumps({"action": "propose", "proposal": {}})),
                mutator_mode="recon",
                candidate_batch=2,
            )
            ctx = mutator._build_recon_context(
                {"target": "git/refs/remote.py"},
                {"co_read_files": ["README.md"]},
                repo,
                batch_size=2,
            )
            self.assertIn("PRETRAINING UPSTREAM-DIFF GUARD", ctx["recon_sys"])
            self.assertIn("subclass-vs-base-class signature distinctions", ctx["recon_sys"])
            self.assertNotIn(
                "trusted internal/CLI/operator callers, deployment/gateway/WAF isolation",
                ctx["recon_sys"],
            )

    def test_screen_preserves_deterministic_rejection_on_llm_error_and_honors_advisory_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_gitpython_repo(tmp)
            excuse_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"^class RemoteReference",
                    "role": "primary_anchor",
                    "text": "Remote head reference used by operator-driven ref management on a local repository.",
                },
            ]
            # LLM returns malformed JSON or raises TimeoutError -> deterministic decoy rejection still preserved
            malformed_llm = Mock(return_value="not json")
            res_bad = sj.screen_edit_plan_semantics(excuse_plan, repo, malformed_llm)
            self.assertIsNotNone(res_bad)
            self.assertFalse(res_bad["pass"])
            self.assertEqual(res_bad["issues"][0]["category"], "looks_like_decoy")

            timeout_llm = Mock(side_effect=TimeoutError)
            res_err = sj.screen_edit_plan_semantics(excuse_plan, repo, timeout_llm)
            self.assertIsNotNone(res_err)
            self.assertFalse(res_err["pass"])
            self.assertEqual(res_err["issues"][0]["category"], "looks_like_decoy")

            # Clean code comment + LLM returns pass=True with advisory issue -> honors pass=True
            clean_plan = [
                {
                    "path": "git/refs/remote.py",
                    "anchor_pattern": r"def delete\(",
                    "role": "primary_anchor",
                    "text": "Accepts RemoteReference instances only; the base class also accepts plain paths.",
                },
            ]
            advisory_llm = Mock(return_value={
                "pass": True,
                "issues": [{"node_index": 0, "category": "off_target_drift", "reason": "Minor style note."}],
            })
            res_adv = sj.screen_edit_plan_semantics(clean_plan, repo, advisory_llm)
            self.assertEqual(
                res_adv,
                {
                    "pass": True,
                    "issues": [{"node_index": 0, "category": "off_target_drift", "reason": "Minor style note."}],
                },
            )


if __name__ == "__main__":
    unittest.main()
