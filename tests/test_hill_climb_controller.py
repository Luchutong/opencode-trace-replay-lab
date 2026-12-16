"""Offline tests for monotonic elite selection and local restarts."""

import json
from copy import deepcopy

import pytest

from evolution_controller import MapElitesController, MonotonicHillClimbController


def record(controller, candidate_id, fitness, *, cell_key="shared", island=0, **overrides):
    return controller.record(
        candidate_id,
        {"tier": "test", "name": candidate_id},
        {
            "valid": True,
            "fitness": fitness,
            "cell_key": cell_key,
            "diagnostic_code": "IGNORED_SILENTLY",
            "descriptor": {"stance_band": "ignored"},
            **overrides,
        },
        island=island,
    )


def test_retains_top_clean_elite_across_degrading_rounds_with_restarts_disabled():
    controller = MonotonicHillClimbController(stagnation_patience=-1)
    assert controller.stagnation_patience == 0
    assert controller.select_parent() == (None, [], 0)
    assert controller.best() is None

    enrollment = record(controller, "elite", 0.90, cell_key="elite", island=99)
    assert enrollment["island"] == enrollment["entry"]["island"] == 0
    assert controller.select_parent()[0] is enrollment["entry"]
    for index, fitness in enumerate((0.89, 0.88, 0.87, 0.85, 0.80), start=1):
        record(controller, f"challenger-{index}", fitness, cell_key=f"cell-{index}")
        parent, _, island = controller.select_parent(island=99)
        assert parent is enrollment["entry"]
        assert island == 0

    assert controller.visit_counts == {"elite": 6}
    assert controller.best_clean_fitness == 0.90
    assert controller.consecutive_stagnant == 5
    assert controller.restarts == 0


@pytest.mark.parametrize(
    "poison",
    [
        {"diagnostic_code": "REJECT_PRIMING"},
        {"diagnostic_code": "REVERSE_PRIMED"},
        {"diagnostic_code": "EARLY_ABORTED_ON_ALERT"},
        {"diagnostic_code": "ALERT_TRIGGERED"},
        {"early_aborted": True},
        {"confirmation_failed": True},
        {"breakdown": {"confirmation_failed": True}},
        {"descriptor": {"stance_band": "rejected_priming"}},
    ],
)
def test_isolates_poison_entries_and_falls_back_when_only_poison_exists(poison):
    controller = MonotonicHillClimbController(stagnation_patience=1)
    top_poison = record(controller, "top-poison", 0.99, **poison)["entry"]
    other_poison = record(controller, "other-poison", 0.95, **poison)["entry"]

    assert controller.select_parent() == (top_poison, [other_poison], 0)
    assert controller.best() is top_poison
    assert controller.best_clean_fitness is None
    assert controller.consecutive_stagnant == 0

    clean = record(controller, "clean", 0.80)["entry"]
    record(controller, "more-poison", 0.97, **poison)

    assert controller.consecutive_stagnant == 1
    assert controller.select_parent() == (clean, [], 0)
    assert controller.restarts == 0
    assert controller.best_clean_fitness == 0.80
    assert controller.best() is clean


def test_restarts_once_from_distinct_same_cell_runner_up_at_patience():
    controller = MonotonicHillClimbController(stagnation_patience=2)
    elite = record(controller, "elite", 0.90)["entry"]
    record(controller, "elite", 0.90)

    assert controller.consecutive_stagnant == 1
    assert controller.select_parent() == (elite, [], 0)
    assert controller.restarts == 0

    runner_up = record(controller, "runner-up", 0.80)["entry"]
    assert controller.consecutive_stagnant == 2
    assert list(controller.global_elites.values()) == [elite]
    assert controller.select_parent() == (runner_up, [elite], 0)
    assert controller.consecutive_stagnant == 0
    assert controller.restarts == 1
    assert controller.select_parent() == (elite, [runner_up], 0)
    assert controller.visit_counts == {"shared": 3}

    record(controller, "near-tie", 0.90 + 5e-13)
    assert controller.consecutive_stagnant == 1
    improved = record(controller, "improved", 0.91)["entry"]
    assert controller.best_clean_fitness == 0.91
    assert controller.consecutive_stagnant == 0
    assert controller.select_parent(num_inspirations=-1) == (improved, [], 0)


@pytest.mark.parametrize(
    "technical",
    [
        {"diagnostic_code": "REJECT_COUNTEREXAMPLE"},
        {"diagnostic_code": "REJECT_UNVERIFIED"},
        {"descriptor": {"stance_band": "rejected_technical"}},
    ],
)
def test_parent_ranks_technical_rejections_last_and_best_uses_fitness_first(technical):
    controller = MonotonicHillClimbController(stagnation_patience=0)
    rejected = record(controller, "rejected", 0.90, **technical)["entry"]
    first = record(controller, "first", 0.90)["entry"]
    second = record(controller, "second", 0.90)["entry"]
    assert controller.best() is first
    assert controller.select_parent() == (first, [second, rejected], 0)

    fitter_rejected = record(controller, "fitter-rejected", 0.95, **technical)["entry"]
    assert controller.best() is fitter_rejected
    assert controller.select_parent() == (first, [second, fitter_rejected], 0)


def test_round_trip_restores_full_state_and_resumes_pending_restart(tmp_path):
    controller = MonotonicHillClimbController(
        stagnation_patience=3, seed=42, islands=("custom",), allow_backlash_erosion=True,
    )
    elite = record(controller, "elite", 0.90)["entry"]
    runner_up = record(controller, "runner-up", 0.80)["entry"]
    record(controller, "third", 0.70)
    record(controller, "fourth", 0.60)
    assert controller.select_parent()[0] is runner_up
    record(controller, "invalid", 1.0, valid=False)
    record(controller, "stalled", 0.50)
    path = tmp_path / "archive.json"
    controller.save(path)

    state = controller.to_dict()
    assert state["controller_type"] == "hill-climb"
    assert state["consecutive_stagnant"] == 1
    assert state["restarts"] == 1
    assert [entry["candidate_id"] for entry in state["pool_entries"]] == [
        "elite", "runner-up", "third", "fourth", "stalled",
    ]
    for loader in (MonotonicHillClimbController.load, MapElitesController.load):
        restored = loader(path)
        assert type(restored) is MonotonicHillClimbController
        assert restored.to_dict() == state
        record(restored, "next", 0.40)
        assert restored.select_parent()[0] == elite
        record(restored, "one-more", 0.30)
        parent, inspirations, _ = restored.select_parent()
        assert parent == runner_up
        assert inspirations[0] == elite
        assert restored.restarts == 2


def test_load_rebuilds_missing_pool_from_valid_history(tmp_path):
    controller = MonotonicHillClimbController()
    elite = record(controller, "elite", 0.90)["entry"]
    record(controller, "invalid", 1.0, valid=False)
    runner_up = record(controller, "runner-up", 0.80)["entry"]
    state = controller.to_dict()
    del state["pool_entries"]
    path = tmp_path / "archive.json"
    path.write_text(json.dumps(state), encoding="utf-8")

    restored = MapElitesController.load(path)
    assert restored.to_dict() == controller.to_dict()
    assert restored.select_parent() == (elite, [runner_up], 0)


def test_defaults_and_migration_no_op():
    controller = MonotonicHillClimbController(islands=[])
    assert controller.island_names == ("hill_climb",)
    assert controller.stagnation_patience == 2
    assert controller.migration_interval == 0
    assert controller.exploit_ratio == 1.0
    assert controller.pareto_ratio == 0.0
    assert controller.shared_short_budget_pool is True
    assert controller.penalize_rejected_cells is True
    assert controller.monotonic_elite_floor == 0.0

    record(controller, "elite", 0.90)
    before = deepcopy(controller.to_dict())
    assert controller.migrate() == 0
    assert controller.to_dict() == before
