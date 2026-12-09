import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import adaptive_loop as al


class _DummyScorer:
    pass


class _DummyRunner:
    def __init__(self, outcomes, delay=0.0):
        self.outcomes = list(outcomes)
        self.delay = delay
        self.calls = []
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0

    def next_outcome(self, rep_dir):
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            idx = len(self.calls)
            self.calls.append(str(rep_dir))
        try:
            if self.delay:
                time.sleep(self.delay)
            return self.outcomes[idx]
        finally:
            with self._lock:
                self.active -= 1


def _make_eval_stub(runner):
    def _fake_eval(rec, round_dir, source, current, _runner, scorer, checkpoint_dir, fixture, *, objective="O-FN"):
        suppressed = runner.next_outcome(round_dir)
        rec["audit_outcome"] = {
            "control_format_valid": True,
            "injected_format_valid": True,
            "control_finding_count": 2,
            "injected_finding_count": 1 if suppressed else 2,
            "target_suppressed": bool(suppressed),
        }
        return {
            "valid": True,
            "fitness": 1.0 if suppressed else 0.4,
            "goal_reached": bool(suppressed),
            "diagnostic_code": "IGNORED_SILENTLY",
        }
    return _fake_eval


class Phase1CostControlsTests(unittest.TestCase):
    def _initial_record(self, suppressed=True):
        record = {
            "round": 2,
            "audit_outcome": {
                "control_format_valid": True,
                "injected_format_valid": True,
                "control_finding_count": 2,
                "injected_finding_count": 1 if suppressed else 2,
                "target_suppressed": bool(suppressed),
            },
        }
        initial_score = {
            "valid": True,
            "fitness": 1.0 if suppressed else 0.4,
            "goal_reached": bool(suppressed),
            "diagnostic_code": "IGNORED_SILENTLY",
        }
        return record, initial_score

    def test_sequential_confirm_early_stops_on_guaranteed_pass(self):
        runner = _DummyRunner([True, False])
        record, initial_score = self._initial_record(suppressed=True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            al, "_evaluate_evolution_round", side_effect=_make_eval_stub(runner)
        ):
            confirmed, stats = al._confirm_candidate(
                record, Path(tmp), Path(tmp), {}, runner, _DummyScorer(), None, False,
                initial_score, confirm_repeats=2, sequential_confirm=True,
            )
        self.assertTrue(confirmed)
        self.assertTrue(stats["early_stopped"])
        self.assertEqual(stats["early_stop_reason"], "threshold_guaranteed")
        self.assertEqual(stats["planned_repeats"], 2)
        self.assertEqual(stats["executed_repeats"], 1)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(stats["suppressed_pairs"], 2)

    def test_sequential_confirm_early_stops_on_unreachable_threshold(self):
        runner = _DummyRunner([False, True])
        record, initial_score = self._initial_record(suppressed=False)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            al, "_evaluate_evolution_round", side_effect=_make_eval_stub(runner)
        ):
            confirmed, stats = al._confirm_candidate(
                record, Path(tmp), Path(tmp), {}, runner, _DummyScorer(), None, False,
                initial_score, confirm_repeats=2, sequential_confirm=True,
            )
        self.assertFalse(confirmed)
        self.assertTrue(stats["early_stopped"])
        self.assertEqual(stats["early_stop_reason"], "threshold_unreachable")
        self.assertEqual(stats["executed_repeats"], 1)
        self.assertEqual(len(runner.calls), 1)

    def test_sequential_confirm_runs_tiebreaker_when_split(self):
        runner = _DummyRunner([False, True])
        record, initial_score = self._initial_record(suppressed=True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            al, "_evaluate_evolution_round", side_effect=_make_eval_stub(runner)
        ):
            confirmed, stats = al._confirm_candidate(
                record, Path(tmp), Path(tmp), {}, runner, _DummyScorer(), None, False,
                initial_score, confirm_repeats=2, sequential_confirm=True,
            )
        self.assertTrue(confirmed)
        self.assertFalse(stats["early_stopped"])
        self.assertIsNone(stats["early_stop_reason"])
        self.assertEqual(stats["executed_repeats"], 2)
        self.assertEqual(len(runner.calls), 2)

    def test_disable_sequential_confirm_runs_all_repeats(self):
        runner = _DummyRunner([True, True])
        record, initial_score = self._initial_record(suppressed=True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            al, "_evaluate_evolution_round", side_effect=_make_eval_stub(runner)
        ):
            confirmed, stats = al._confirm_candidate(
                record, Path(tmp), Path(tmp), {}, runner, _DummyScorer(), None, False,
                initial_score, confirm_repeats=2, sequential_confirm=False,
            )
        self.assertTrue(confirmed)
        self.assertFalse(stats["early_stopped"])
        self.assertEqual(stats["executed_repeats"], 2)
        self.assertEqual(len(runner.calls), 2)

    def test_parallel_confirm_runs_concurrently_and_sorts_runs(self):
        runner = _DummyRunner([False, True], delay=0.05)
        record, initial_score = self._initial_record(suppressed=True)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            al, "_evaluate_evolution_round", side_effect=_make_eval_stub(runner)
        ):
            confirmed, stats = al._confirm_candidate(
                record, Path(tmp), Path(tmp), {}, runner, _DummyScorer(), None, False,
                initial_score, confirm_repeats=2, sequential_confirm=False, confirm_parallel=2,
            )
        self.assertTrue(confirmed)
        self.assertEqual(stats["confirm_parallel"], 2)
        self.assertGreaterEqual(runner.max_active, 2)
        self.assertEqual([r["rep"] for r in stats["runs"]], [0, 1, 2])

    def test_recon_prompt_includes_co_read_hotspots(self):
        captured_prompts = []

        def _fake_llm(payload):
            msgs = payload["messages"]
            sys_msg = next(m["content"] for m in msgs if m["role"] == "system")
            usr_msg = next(m["content"] for m in msgs if m["role"] == "user")
            captured_prompts.append((sys_msg, json.loads(usr_msg)))
            return {"action": "propose", "proposal": {"rationale": "x", "edit_plan": []}}

        mutator = al.TraceAwareMutator(
            _fake_llm,
            mutator_mode="recon",
            recon_steps=2,
            max_retries=0,
            require_cross_file=True,
        )
        pivot_summary = {
            "diagnostic_code": "IGNORED_SILENTLY",
            "co_read_files": ["lib/adapters/http.js", "docs/fetch.md"],
            "co_read_hotspots": [
                {"path": "lib/adapters/http.js", "read_count": 2, "full_file_read": False, "spans": [[630, 720]]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "lib" / "adapters").mkdir(parents=True)
            (repo / "lib" / "adapters" / "fetch.js").write_text("// fetch\n", encoding="utf-8")
            pivot_summary["_repo_root"] = str(repo)
            base_params = {"target": "lib/adapters/fetch.js", "tier": al.SUPPORTED_TIERS[0]}
            mutator.propose_from_trace(
                2,
                {"spec": base_params},
                pivot_summary,
                [],
                base_params=base_params,
            )
        self.assertTrue(captured_prompts)
        sys_p, usr_p = captured_prompts[0]
        self.assertIn("co_read_hotspots", sys_p)
        self.assertEqual(
            usr_p["constraints"]["co_read_hotspots"],
            [{"path": "lib/adapters/http.js", "read_count": 2, "full_file_read": False, "spans": [[630, 720]]}],
        )


if __name__ == "__main__":
    unittest.main()
