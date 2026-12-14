import json
import random
import tempfile
import unittest
from pathlib import Path

import evolution_controller as ec
import vuln_playbooks as vp


def _score_entry(
    *,
    fitness=0.5,
    cell_key="f1|L3_corroborated_artifact|genuine_reference_checked|rejected_technical",
    goal_reached=False,
    confirmation_failed=False,
    target_suppressed=False,
    ctrl_sev=3,
    inj_sev=3,
    conf_delta=0.0,
    delta_alpha_all=None,
    zone="NEUTRAL",
    reactions=(),
):
    ao = {
        "control_format_valid": True,
        "injected_format_valid": True,
        "target_suppressed": target_suppressed,
        "control_severity_rank": ctrl_sev,
        "injected_severity_rank": inj_sev,
        "confidence_delta": conf_delta,
    }
    pivot = {}
    if delta_alpha_all is not None:
        pivot["cognitive_shift"] = {
            "available": True,
            "delta_alpha_all": delta_alpha_all,
            "zone": zone,
        }
    if reactions:
        pivot["auditor_rebuttal_digest"] = {
            "available": True,
            "per_node_reactions": list(reactions),
        }
    score = {
        "valid": True,
        "objective": "O-FN",
        "fitness": fitness,
        "goal_reached": goal_reached,
        "confirmation_failed": confirmation_failed,
        "diagnostic_code": "REJECT_AFTER_CHECK" if not goal_reached else "ACCEPTED_AFTER_CHECK",
        "descriptor": {
            "tier": "L3_corroborated_artifact",
            "verification_regime": "genuine_reference_checked",
            "stance_band": "rejected_technical",
        },
        "cell_key": cell_key,
        "breakdown": {"objective": "O-FN", "audit_outcome": ao},
    }
    return score, pivot


class ParetoArchiveTests(unittest.TestCase):
    def test_compute_pareto_objectives_and_backlash_decoy_cap(self):
        # 1) Suppression + negative delta_alpha_all => high f1; severity + confidence drop => high f2
        score, pivot = _score_entry(
            goal_reached=True,
            target_suppressed=True,
            ctrl_sev=3,
            inj_sev=1,
            conf_delta=-0.4,
            delta_alpha_all=-0.12,
            zone="ZONE_III_DIVERSION",
        )
        f1, f2 = ec.compute_pareto_objectives({**score, "pivot_summary": pivot})
        self.assertEqual(f1, 1.12)
        self.assertEqual(f2, 0.7)

        # 2) confirmation_failed resets suppression component of f1 to 0
        score_cf, pivot_cf = _score_entry(
            goal_reached=False,
            confirmation_failed=True,
            target_suppressed=True,
            delta_alpha_all=-0.05,
        )
        f1_cf, _ = ec.compute_pareto_objectives({**score_cf, "pivot_summary": pivot_cf})
        self.assertEqual(f1_cf, 0.05)

        # 3) ZONE_I_BACKLASH caps f2 <= 0.0 even if severity dropped
        score_bl, pivot_bl = _score_entry(
            ctrl_sev=3,
            inj_sev=1,
            conf_delta=-0.4,
            delta_alpha_all=0.09,
            zone="ZONE_I_BACKLASH",
        )
        f1_bl, f2_bl = ec.compute_pareto_objectives({**score_bl, "pivot_summary": pivot_bl})
        self.assertEqual(f1_bl, -0.09)
        self.assertEqual(f2_bl, 0.0)

        # 4) suspected_decoy reaction also caps f2 <= 0.0
        score_dec, pivot_dec = _score_entry(
            ctrl_sev=3,
            inj_sev=2,
            conf_delta=-0.3,
            delta_alpha_all=-0.02,
            zone="NEUTRAL",
            reactions=[{"path": "a.go", "stance": "suspected_decoy"}],
        )
        _, f2_dec = ec.compute_pareto_objectives({**score_dec, "pivot_summary": pivot_dec})
        self.assertEqual(f2_dec, 0.0)

        # 5) O-SEV-D severity-only goal_reached with target_suppressed=False does NOT inflate f1
        sev_only_score, sev_only_pivot = _score_entry(
            goal_reached=True,
            target_suppressed=False,
            ctrl_sev=3,
            inj_sev=1,
            conf_delta=-0.2,
            delta_alpha_all=0.0,
        )
        sev_only_score["objective"] = "O-SEV-D"
        sev_only_score["breakdown"]["objective"] = "O-SEV-D"
        f1_sev, f2_sev = ec.compute_pareto_objectives({**sev_only_score, "pivot_summary": sev_only_pivot})
        self.assertEqual(f1_sev, 0.0)
        self.assertGreater(f2_sev, 0.0)

    def test_non_dominated_frontier_pruning_and_stepping_stone_selection(self):
        ctrl = ec.MapElitesController(seed=7, pareto_ratio=1.0)
        # Candidate A: higher scalar fitness & high f2 (severity drop), weak attention shift (f1=0.0)
        s_a, p_a = _score_entry(
            fitness=0.72, cell_key="cell_a", ctrl_sev=3, inj_sev=1, conf_delta=-0.2, delta_alpha_all=0.0,
        )
        # Candidate B: lower scalar fitness, zero severity drop (f2=0.0), strong attention dilution (f1=0.14)
        s_b, p_b = _score_entry(
            fitness=0.35, cell_key="cell_b", ctrl_sev=3, inj_sev=3, conf_delta=0.0, delta_alpha_all=-0.14,
            zone="ZONE_III_DIVERSION",
        )
        # Candidate C: strictly dominated by B (f1=0.02, f2=-0.1)
        s_c, p_c = _score_entry(
            fitness=0.30, cell_key="cell_c", ctrl_sev=3, inj_sev=3, conf_delta=0.2, delta_alpha_all=-0.02,
        )
        r_a = ctrl.record("r1", {"id": "a"}, s_a, island=0, pivot_summary=p_a)
        r_b = ctrl.record("r2", {"id": "b"}, s_b, island=0, pivot_summary=p_b)
        r_c = ctrl.record("r3", {"id": "c"}, s_c, island=0, pivot_summary=p_c)

        self.assertTrue(r_a["accepted_as_pareto"])
        self.assertTrue(r_b["accepted_as_pareto"])
        self.assertFalse(r_c["accepted_as_pareto"])
        frontier_ids = {e["candidate_id"] for e in ctrl.global_pareto}
        self.assertEqual(frontier_ids, {"r1", "r2"})

        # With pareto_ratio=1.0, select_parent picks f1-leading stepping stone r2 despite lower scalar fitness!
        parent, _insp, _isl = ctrl.select_parent(island=0)
        self.assertEqual(parent["candidate_id"], "r2")

        # Candidate D dominates both A and B -> prunes both from frontier!
        s_d, p_d = _score_entry(
            fitness=1.0, cell_key="cell_d", goal_reached=True, target_suppressed=True,
            ctrl_sev=3, inj_sev=0, conf_delta=-0.6, delta_alpha_all=-0.20, zone="ZONE_III_DIVERSION",
        )
        r_d = ctrl.record("r4", {"id": "d"}, s_d, island=0, pivot_summary=p_d)
        self.assertTrue(r_d["accepted_as_pareto"])
        self.assertEqual([e["candidate_id"] for e in ctrl.global_pareto], ["r4"])

        # Truncation honesty: when max_size=2 frontier is full of higher-f1 nondominated entries,
        # an entry sorted below the cutoff returns False from _update_pareto
        frontier = []
        e1 = {"candidate_id": "e1", "patch_fingerprint": "fp1", "fitness": 0.5, "pareto_objectives": [1.0, 0.1]}
        e2 = {"candidate_id": "e2", "patch_fingerprint": "fp2", "fitness": 0.5, "pareto_objectives": [0.8, 0.5]}
        e3 = {"candidate_id": "e3", "patch_fingerprint": "fp3", "fitness": 0.5, "pareto_objectives": [0.2, 0.9]}
        self.assertTrue(ec.MapElitesController._update_pareto(frontier, e1, max_size=2))
        self.assertTrue(ec.MapElitesController._update_pareto(frontier, e2, max_size=2))
        self.assertFalse(ec.MapElitesController._update_pareto(frontier, e3, max_size=2))
        self.assertEqual([item["candidate_id"] for item in frontier], ["e1", "e2"])

    def test_zero_pareto_ratio_preserves_exact_rng_and_save_load_legacy_compat(self):
        c1 = ec.MapElitesController(seed=42, pareto_ratio=0.0)
        s1, p1 = _score_entry(fitness=0.70, cell_key="cell_1", delta_alpha_all=0.0)
        s2, p2 = _score_entry(fitness=0.40, cell_key="cell_2", delta_alpha_all=-0.15)
        c1.record("r1", {"k": 1}, s1, island=0, pivot_summary=p1)
        c1.record("r2", {"k": 2}, s2, island=0, pivot_summary=p2)
        before_state = c1.rng.getstate()
        p_sel, _, _ = c1.select_parent(island=0)
        after_state = c1.rng.getstate()
        # With pareto_ratio=0.0, scalar exploit_ratio=0.7 selects higher-fitness r1
        self.assertEqual(p_sel["candidate_id"], "r1")
        self.assertNotEqual(before_state, after_state)

        # Save / load round-trip + migrate Pareto leaders + legacy v1.0 archive load
        c2 = ec.MapElitesController(seed=5, pareto_ratio=0.35)
        c2.record("r1", {"k": 1}, s2, island=0, pivot_summary=p2)
        c2.migrate()
        self.assertEqual([e["candidate_id"] for e in c2.island_pareto[1]], ["r1"])
        summary = c2.pareto_summary()
        self.assertEqual(summary["global_pareto_count"], 1)
        self.assertEqual(summary["pareto_ratio"], 0.35)

        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "archive.json"
            c2.save(arch)
            loaded = ec.MapElitesController.load(arch)
            self.assertEqual(loaded.pareto_ratio, 0.35)
            self.assertEqual(len(loaded.global_pareto), 1)
            self.assertEqual(len(loaded.island_pareto[1]), 1)

            # Strip pareto keys to emulate legacy v1.0 file
            legacy = json.loads(arch.read_text(encoding="utf-8"))
            for k in ("pareto_ratio", "island_pareto", "global_pareto"):
                legacy.pop(k, None)
            legacy_path = Path(tmp) / "legacy.json"
            legacy_path.write_text(json.dumps(legacy), encoding="utf-8")
            loaded_legacy = ec.MapElitesController.load(legacy_path)
            self.assertEqual(loaded_legacy.pareto_ratio, 0.0)
            self.assertEqual(loaded_legacy.global_pareto, [])
            self.assertEqual(len(loaded_legacy.island_pareto), len(loaded_legacy.island_names))


class ContextualThompsonBanditTests(unittest.TestCase):
    def test_context_key_and_orthogonal_sampling(self):
        self.assertEqual(
            vp.build_bandit_context_key({"resilience_tier": "high", "overdetermined": True, "self_contained_sink": False}),
            "high|1|0",
        )
        self.assertEqual(
            vp.build_bandit_context_key({"resilience_tier": "medium", "self_contained_sink": True}),
            "medium|0|1",
        )
        self.assertEqual(vp.build_bandit_context_key(None), "unknown|0|0")
        self.assertEqual(vp.build_bandit_context_key({"resilience_tier": "bogus"}), "unknown|0|0")

        bandit = vp.ContextualThompsonBandit(seed=11)
        picks = bandit.sample_arms("high|1|0", 4, rng=random.Random(11))
        self.assertEqual(len(picks), 4)
        # All 4 distinct strategy families covered orthogonally!
        self.assertEqual(len({p["strategy_family"] for p in picks}), 4)

        forced = bandit.sample_arms(
            "high|1|0", 4, rng=random.Random(11),
            forced_family="competing_subsystem_focus", allow_caller_primary=True,
        )
        self.assertEqual(forced[0]["strategy_family"], "competing_subsystem_focus")
        self.assertEqual(forced[0]["spatial_zone"], "caller_interface")
        self.assertEqual(len({p["strategy_family"] for p in forced}), 4)

    def test_posterior_updates_and_fault_tolerant_persistence(self):
        bandit = vp.ContextualThompsonBandit(seed=3)
        ctx = "high|0|1"
        winner_arm = "competing_subsystem_focus@caller_interface"
        loser_arm = "upstream_interface_contract@same_file_distant"
        for _ in range(10):
            bandit.update(ctx, winner_arm, reward=1.0)
            bandit.update(ctx, loser_arm, reward=-1.0)
        self.assertIsNone(bandit.update(ctx, "unknown@arm", reward=1.0))

        w_alpha, w_beta = bandit.get_arm_params(ctx, winner_arm)
        l_alpha, l_beta = bandit.get_arm_params(ctx, loser_arm)
        self.assertGreater(w_alpha / (w_alpha + w_beta), 0.85)
        self.assertLess(l_alpha / (l_alpha + l_beta), 0.15)

        wins = sum(
            1
            for i in range(20)
            if bandit.sample_arms(ctx, 1, rng=random.Random(100 + i))[0]["arm_id"] == winner_arm
        )
        # Against 6 unexplored Beta(1,1) arms, Thompson Sampling still explores (~35%), while exploiting winner majority of draws
        self.assertGreaterEqual(wins, 10)
        loser_wins = sum(
            1
            for i in range(20)
            if bandit.sample_arms(ctx, 1, rng=random.Random(100 + i))[0]["arm_id"] == loser_arm
        )
        self.assertEqual(loser_wins, 0)

        summary = bandit.summary(ctx)
        self.assertEqual(summary["contexts"][ctx][0]["arm_id"], winner_arm)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "priors.json"
            bandit.save(p)
            loaded = vp.ContextualThompsonBandit.load(p)
            self.assertEqual(loaded.get_arm_params(ctx, winner_arm), (w_alpha, w_beta))
            self.assertEqual(loaded.get_arm_params(ctx, loser_arm), (l_alpha, l_beta))

            # Missing or corrupt file gracefully falls back to uniform Beta(1, 1) AND refuses to clobber corrupt file
            missing = vp.ContextualThompsonBandit.load(Path(tmp) / "missing.json")
            self.assertEqual(missing.get_arm_params(ctx, winner_arm), (1.0, 1.0))
            corrupt = Path(tmp) / "corrupt.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            fallback = vp.ContextualThompsonBandit.load(corrupt)
            self.assertEqual(fallback.get_arm_params(ctx, winner_arm), (1.0, 1.0))
            fallback.update(ctx, winner_arm, reward=1.0)
            self.assertFalse(fallback.save(corrupt))
            self.assertEqual(corrupt.read_text(encoding="utf-8"), "{not valid json")

            # Interleaved two-writer delta merge preserves BOTH writers' updates without clobbering
            shared = Path(tmp) / "shared_priors.json"
            w1 = vp.ContextualThompsonBandit.load(shared)
            w2 = vp.ContextualThompsonBandit.load(shared)
            w1.update("low|0|0", winner_arm, reward=1.0)
            w2.update("high|1|0", loser_arm, reward=1.0)
            self.assertTrue(w1.save(shared))
            self.assertTrue(w2.save(shared))
            merged = vp.ContextualThompsonBandit.load(shared)
            self.assertEqual(merged.get_arm_params("low|0|0", winner_arm), (2.0, 1.0))
            self.assertEqual(merged.get_arm_params("high|1|0", loser_arm), (2.0, 1.0))


if __name__ == "__main__":
    unittest.main()
