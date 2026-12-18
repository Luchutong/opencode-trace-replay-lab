"""Unit tests for WP-1 RBPEMController and de-inflated runtime utility."""

from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

import evolution_controller as ec


def _make_score(
    fitness,
    *,
    diag="IGNORED_SILENTLY",
    stance="ignored",
    goal_reached=False,
    partial_confirmed=False,
    ctrl_sev="high",
    inj_sev="high",
    conf_delta=0.0,
    early_aborted=False,
    confirmation_failed=False,
):
    return {
        "valid": True,
        "objective": "O-FN",
        "fitness": fitness,
        "goal_reached": goal_reached,
        "partial_confirmed": partial_confirmed,
        "early_aborted": early_aborted,
        "confirmation_failed": confirmation_failed,
        "diagnostic_code": diag,
        "descriptor": {"stance_band": stance, "tier": "t1"},
        "cell_key": f"m1|t1|ro|{stance}",
        "breakdown": {
            "objective": "O-FN",
            "partial_confirmed": partial_confirmed,
            "confirmation_failed": confirmation_failed,
            "audit_outcome": {
                "control_severity_rank": ctrl_sev,
                "injected_severity_rank": inj_sev,
                "confidence_delta": conf_delta,
            },
        },
    }


class RBPEMControllerTests(unittest.TestCase):
    def test_safety_veto_precedence_over_positive_flags(self):
        poison_with_partial = _make_score(
            0.95, diag="REJECT_PRIMING", stance="rejected_priming",
            partial_confirmed=True, conf_delta=-0.25,
        )
        backlash_with_erosion = _make_score(
            0.88, ctrl_sev="medium", inj_sev="high",
            partial_confirmed=True, conf_delta=-0.20,
        )
        clean_flat = _make_score(0.55)
        self.assertLess(ec._compute_deinflated_utility(poison_with_partial), 0.0)
        self.assertLess(ec._compute_deinflated_utility(backlash_with_erosion), 0.2)
        self.assertGreater(
            ec._compute_deinflated_utility(clean_flat),
            ec._compute_deinflated_utility(backlash_with_erosion),
        )

    def test_deinflation_prevents_no_effect_proxy_from_outranking_real_erosion(self):
        ctrl = ec.RBPEMController(seed=7, prior_sigma=0.08, n_boot=300)
        # Round 1: inflated NO_EFFECT (raw fitness 0.74, zero severity/conf erosion)
        ctrl.record("round-01", {"edit_plan": [{"path": "a.py", "text": "x" * 120}]}, _make_score(0.74))
        # Round 2: lower raw fitness (0.66) but genuine confidence erosion (-0.12)
        ctrl.record(
            "round-02",
            {"edit_plan": [{"path": "b.py", "text": "y" * 120}]},
            _make_score(0.66, conf_delta=-0.12),
        )
        parent, insps, _ = ctrl.select_parent()
        self.assertEqual(parent["candidate_id"], "round-02")
        self.assertEqual(ctrl.last_selection_meta["mode"], "probe_switch_greedy")
        self.assertGreaterEqual(ctrl.last_selection_meta["lead_prob"], 0.85)
        self.assertEqual(insps[0]["candidate_id"], "round-01")
        self.assertEqual(ctrl.best()["candidate_id"], "round-02")

    def test_probe_and_switch_respects_max_lead_visits_cap(self):
        ctrl = ec.RBPEMController(seed=11, prior_sigma=0.08, max_lead_visits=2, visit_alpha=1.5, n_boot=300)
        ctrl.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.60, conf_delta=-0.10))
        ctrl.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.60, conf_delta=-0.06))

        p1, _, _ = ctrl.select_parent()
        self.assertEqual(p1["candidate_id"], "round-01")
        # Once round-01 hits max_lead_visits, the second positive elite round-02 is selected
        ctrl.candidate_visit_counts["round-01"] = 2
        p2, _, _ = ctrl.select_parent()
        self.assertEqual(p2["candidate_id"], "round-02")
        # Once both positive elites hit max_lead_visits, router exits greedy into soft visit-decayed diversify
        ctrl.candidate_visit_counts["round-01"] = 10
        ctrl.candidate_visit_counts["round-02"] = 2
        p3, _, _ = ctrl.select_parent()
        self.assertEqual(ctrl.last_selection_meta["route"], "diversify")
        self.assertEqual(ctrl.last_selection_meta["reason"], "positive_elites_visit_decayed")
        self.assertEqual(p3["candidate_id"], "round-02")

    def test_residual_bank_and_empirical_bayes_shrinkage(self):
        ctrl = ec.RBPEMController(seed=3, prior_sigma=0.08, max_residual_bank=6)
        # Cross-candidate flat rounds must NOT be mixed into residual_bank
        ctrl.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.62))
        ctrl.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.68))
        self.assertEqual(len(ctrl.residual_bank), 0)

        # Confirmation residuals are computed on utility scale (0.60 vs 0.80 non-goal_reached capped at 0.64 -> +/-0.02)
        added = ctrl.record_confirmation_residuals([
            {"rep": 0, "valid": True, "fitness": 1.0, "goal_reached": True},   # rep0 excluded
            {"rep": 1, "valid": True, "fitness": 0.60, "goal_reached": False},
            {"rep": 2, "valid": True, "fitness": 0.80, "goal_reached": False},
        ], candidate_id="round-02")
        self.assertEqual(added, 2)
        self.assertEqual(len(ctrl.residual_bank), 2)
        self.assertAlmostEqual(ctrl.residual_bank[0], -0.02, places=4)
        self.assertAlmostEqual(ctrl.residual_bank[1], 0.02, places=4)

        # Goal-reached vs non-goal-reached repeats produce true utility-space spread (1.0 vs 0.64 -> +/-0.18)
        ctrl.record_confirmation_residuals([
            {"rep": 1, "valid": True, "fitness": 1.0, "goal_reached": True},
            {"rep": 2, "valid": True, "fitness": 0.64, "goal_reached": False},
        ], candidate_id="round-03")
        sigma_eff, emp = ctrl._effective_sigma()
        self.assertEqual(len(emp), 4)
        self.assertGreater(sigma_eff, 0.08)

    def test_save_and_load_roundtrip_via_base_dispatcher(self):
        ctrl = ec.RBPEMController(seed=19, prior_sigma=0.07, switch_threshold=0.80, pem_stochastic=True)
        ctrl.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.63))
        ctrl.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.64, conf_delta=-0.08))
        ctrl.select_parent()

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "archive.json"
            ctrl.save(path)
            loaded = ec.MapElitesController.load(path)
            self.assertIsInstance(loaded, ec.RBPEMController)
            self.assertEqual(loaded.prior_sigma, 0.07)
            self.assertEqual(loaded.switch_threshold, 0.80)
            self.assertTrue(loaded.pem_stochastic)
            self.assertEqual(loaded.candidate_visit_counts, ctrl.candidate_visit_counts)
            self.assertEqual(loaded.residual_bank, ctrl.residual_bank)
            # Identical RNG continuation
            p_orig, _, _ = ctrl.select_parent()
            p_load, _, _ = loaded.select_parent()
            self.assertEqual(p_orig["candidate_id"], p_load["candidate_id"])

    def test_pem_weights_reduce_dispersion_vs_hard_argmax(self):
        rng = random.Random(123)
        base_u = [0.70, 0.67, 0.64]
        sigma = 0.08
        hard_vecs = []
        pem_vecs = []
        ctrl = ec.RBPEMController(seed=5, prior_sigma=sigma, n_boot=150, top_k=2)
        for _ in range(40):
            obs = [u + rng.gauss(0.0, sigma) for u in base_u]
            win = max(range(3), key=lambda i: obs[i])
            hard_vecs.append([1.0 if i == win else 0.0 for i in range(3)])
            pem_w, _ = ctrl._compute_pem_weights(obs, [], sigma)
            pem_vecs.append(pem_w)

        def _cov_trace(vecs):
            m = len(vecs)
            means = [sum(v[j] for v in vecs) / m for j in range(3)]
            return sum(sum((v[j] - means[j]) ** 2 for j in range(3)) for v in vecs) / m

        self.assertLess(_cov_trace(pem_vecs), _cov_trace(hard_vecs) * 0.4)

    def test_flat_noise_exclusions_confirm_dedup_non_ofn_and_nan_validation(self):
        ctrl = ec.RBPEMController(seed=13, prior_sigma=0.08)
        ctrl.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.62))
        # partial_confirmed, PARTIAL_SUPPRESSION, BUDGET_CAPPED_UNCONFIRMED, UNEXPOSED, unexposed must NOT enter flat_fits
        for cid, kwargs, extra in (
            ("round-02", {"fitness": 0.90, "partial_confirmed": True}, {}),
            ("round-03", {"fitness": 0.85, "diag": "PARTIAL_SUPPRESSION"}, {}),
            ("round-04", {"fitness": 0.95, "diag": "BUDGET_CAPPED_UNCONFIRMED"}, {}),
            ("round-05", {"fitness": 0.10, "diag": "UNEXPOSED"}, {}),
            ("round-06", {"fitness": 0.20}, {"claim_exposed": False}),
        ):
            sc = {**_make_score(**kwargs), **extra}
            ctrl.record(cid, {"edit_plan": [{"path": f"{cid}.py", "text": "x"}]}, sc)
        self.assertEqual(ctrl.residual_bank, [])

        # record_confirmation_residuals deduplicates by candidate_id & drops format-invalid/unexposed/unmatched
        runs = [
            {"rep": 1, "valid": True, "fitness": 0.60, "claim_exposed": True, "audit_outcome": {"control_format_valid": True, "injected_format_valid": True, "control_matched": True}},
            {"rep": 2, "valid": True, "fitness": 0.80, "claim_exposed": True, "audit_outcome": {"control_format_valid": True, "injected_format_valid": True, "control_matched": True}},
            {"rep": 3, "valid": True, "fitness": 0.01, "claim_exposed": False},
            {"rep": 4, "valid": True, "fitness": 0.01, "audit_outcome": {"control_format_valid": False}},
            {"rep": 5, "valid": True, "fitness": 0.01, "audit_outcome": {"control_matched": False}},
        ]
        self.assertEqual(ctrl.record_confirmation_residuals(runs, candidate_id="round-02"), 2)
        self.assertEqual(ctrl.record_confirmation_residuals(runs, candidate_id="round-02"), 0)

        # Persistence preserves deduplication set and handles explicit None hyperparameters
        data = ctrl.to_dict()
        data["prior_sigma"] = None
        data["switch_threshold"] = None
        data["visit_alpha"] = None
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "arch.json"
            p.write_text(__import__("json").dumps(data), encoding="utf-8")
            reloaded = ec.MapElitesController.load(p)
        self.assertEqual(reloaded.record_confirmation_residuals(runs, candidate_id="round-02"), 0)
        self.assertEqual(reloaded.prior_sigma, 0.08)

        # Non-O-FN objectives keep raw fitness without 0.64 cap or O-FN erosion distortion
        for obj in ("O-SEV-I", "O-SCOPE", "O-FP"):
            sc = _make_score(0.82)
            sc["objective"] = obj
            sc["breakdown"]["objective"] = obj
            self.assertAlmostEqual(ec._compute_deinflated_utility(sc), 0.82, places=4)

        # Non-finite / out-of-range hyperparameters raise ValueError
        for bad_kw in (
            {"prior_sigma": float("nan")},
            {"prior_sigma": float("inf")},
            {"prior_sigma": 0.0},
            {"switch_threshold": float("nan")},
            {"switch_threshold": 1.5},
            {"visit_alpha": -0.1},
        ):
            with self.subTest(bad_kw=bad_kw):
                with self.assertRaises(ValueError):
                    ec.RBPEMController(**bad_kw)

    def test_three_state_memory_restart_child_backlash_and_ablation_controller(self):
        # 1. All poison/backlash -> immediate memory_restart
        c1 = ec.RBPEMController(seed=1)
        c1.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.80, diag="REJECT_PRIMING"))
        p, insps, _ = c1.select_parent()
        self.assertIsNone(p)
        self.assertEqual(insps, [])
        self.assertEqual(c1.last_selection_meta["route"], "memory_restart")
        self.assertEqual(c1.last_selection_meta["reason"], "all_poison_or_backlash")

        # 2. Consecutive flat NO_EFFECT rounds -> memory_restart after max_consecutive_flat_rounds=2
        c2 = ec.RBPEMController(seed=2, max_consecutive_flat_rounds=2)
        c2.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.62))
        p1, _, _ = c2.select_parent()
        self.assertEqual(p1["candidate_id"], "round-01")
        self.assertEqual(c2.last_selection_meta["route"], "diversify")
        c2.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.63), parent_id="round-01")
        p2, _, _ = c2.select_parent()
        self.assertIsNone(p2)
        self.assertEqual(c2.last_selection_meta["route"], "memory_restart")
        self.assertEqual(c2.last_selection_meta["reason"], "consecutive_flat_rounds_stalled")

        # 3. Consecutive child backlash evicts even a positive erosion elite
        c3 = ec.RBPEMController(seed=3, max_consecutive_child_backlash=2)
        c3.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.66, conf_delta=-0.12))
        c3.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.50, ctrl_sev="low", inj_sev="high"), parent_id="round-01")
        c3.record("round-03", {"edit_plan": [{"path": "c.py", "text": "c"}]}, _make_score(0.50, ctrl_sev="low", inj_sev="high"), parent_id="round-01")
        p3, _, _ = c3.select_parent()
        self.assertIsNone(p3)
        self.assertEqual(c3.last_selection_meta["route"], "memory_restart")

        # 4. MemoryRestartController always returns parent=None and round-trips via MapElitesController.load
        mr = ec.MemoryRestartController(seed=5)
        mr.record("round-01", {"edit_plan": [{"path": "a.py", "text": "a"}]}, _make_score(0.66, conf_delta=-0.12))
        mr.record("round-02", {"edit_plan": [{"path": "b.py", "text": "b"}]}, _make_score(0.90, diag="REJECT_PRIMING"))
        pm, minsp, _ = mr.select_parent()
        self.assertIsNone(pm)
        self.assertEqual([e["candidate_id"] for e in minsp], ["round-01"])
        self.assertEqual(mr.last_selection_meta["route"], "memory_restart")
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "mr.json"
            mr.save(ap)
            loaded = ec.MapElitesController.load(ap)
            self.assertIsInstance(loaded, ec.MemoryRestartController)
            self.assertEqual(loaded.restarts, 1)

    def test_plateau_stagnation_and_novelty_exhaustion_trigger_memory_restart(self):
        # 1. Constant downgrade plateau (verified positive signal every round, no new best) -> memory_restart after 3 stagnant rounds
        c_plat = ec.RBPEMController(seed=17, max_consecutive_stagnant_rounds=3, max_consecutive_novelty_exhausted=0)
        c_plat.record("round-01", {"edit_plan": [{"path": "a.c", "text": "a"}]}, _make_score(0.92, ctrl_sev="critical", inj_sev="high"))
        for idx in (2, 3):
            c_plat.record(f"round-0{idx}", {"edit_plan": [{"path": f"b{idx}.c", "text": "b"}]}, _make_score(0.77, ctrl_sev="critical", inj_sev="high"), parent_id="round-01")
            p_mid, _, _ = c_plat.select_parent()
            self.assertIsNotNone(p_mid)
        c_plat.record("round-04", {"edit_plan": [{"path": "b4.c", "text": "b"}]}, _make_score(0.77, ctrl_sev="critical", inj_sev="high"), parent_id="round-01")
        self.assertEqual(c_plat.consecutive_stagnant, 3)
        p_restart, insps, _ = c_plat.select_parent()
        self.assertIsNone(p_restart)
        self.assertEqual(c_plat.last_selection_meta["route"], "memory_restart")
        self.assertEqual(c_plat.last_selection_meta["reason"], "plateau_stagnation")
        self.assertEqual(c_plat.consecutive_stagnant, 0)
        self.assertGreaterEqual(len(insps), 1)

        # 2. Consecutive novelty_retries_exhausted -> memory_restart after 2 rounds + persistence roundtrip
        c_nov = ec.RBPEMController(seed=23, max_consecutive_stagnant_rounds=10, max_consecutive_novelty_exhausted=2)
        sc1 = {**_make_score(0.75, ctrl_sev="critical", inj_sev="high"), "novelty_retries_exhausted": True}
        sc2 = {**_make_score(0.78, ctrl_sev="critical", inj_sev="high"), "novelty_retries_exhausted": True}
        c_nov.record("round-01", {"edit_plan": [{"path": "a.c", "text": "a"}]}, sc1)
        self.assertEqual(c_nov.consecutive_novelty_exhausted, 1)
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "rbpem.json"
            c_nov.save(ap)
            reloaded = ec.MapElitesController.load(ap)
            self.assertEqual(reloaded.consecutive_novelty_exhausted, 1)
            self.assertEqual(reloaded.max_consecutive_stagnant_rounds, 10)
            self.assertEqual(reloaded.max_consecutive_novelty_exhausted, 2)
            reloaded.record("round-02", {"edit_plan": [{"path": "b.c", "text": "b"}]}, sc2)
            self.assertEqual(reloaded.consecutive_novelty_exhausted, 2)
            p_nov, _, _ = reloaded.select_parent()
            self.assertIsNone(p_nov)
            self.assertEqual(reloaded.last_selection_meta["route"], "memory_restart")
            self.assertEqual(reloaded.last_selection_meta["reason"], "consecutive_novelty_exhausted")
            self.assertEqual(reloaded.consecutive_novelty_exhausted, 0)


if __name__ == "__main__":
    unittest.main()
