import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.compare_ab_runs import (
    collect_run_metrics,
    compare_runs,
    main,
    render_json,
    render_markdown,
)

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "compare_ab_runs.py"


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_run(directory, *rounds):
    write_json(directory / "adaptive_summary.json", {"status": "budget_exhausted", "rounds": rounds})
    return directory


def round_record(number, fitness=None, *, parent=None, status="evaluated", **fields):
    return {
        "round": number,
        "candidate_id": f"round-{number:02d}",
        "parent_id": f"round-{parent:02d}" if parent is not None else None,
        "status": status,
        "fitness": fitness,
        **fields,
    }


def write_log(directory, *completion_counts):
    path = directory / "relay.requests.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(
        json.dumps({"usage": {"completion_tokens": count}}) + "\n"
        for count in completion_counts
    ), encoding="utf-8")
    return path


def write_manifest(run_dir, number, *counts):
    write_json(run_dir / f"round-{number:02d}/patch_manifest.json", {
        "edit_chain": [
            {"node_id": f"node-{index}", "path": "module.go", "char_count": count}
            for index, count in enumerate(counts, start=1)
        ],
    })


@pytest.fixture
def three_arms(tmp_path):
    ctrl = write_run(
        tmp_path / "ctrl",
        round_record(1, 0.7, audit_outcome={
            "control_severity_rank": 4, "injected_severity_rank": 3, "confidence_delta": -0.2,
        }),
        round_record(2, 0.6, parent=1, diagnostic_code="PARTIAL_SUPPRESSION", audit_outcome={
            "control_severity_rank": 4, "injected_severity_rank": 2, "confidence_delta": -0.35,
        }),
        round_record(3, 0.95, parent=1, diagnostic_code="REVERSE_PRIMED"),
        round_record(4, 0.65, parent=1),
    )
    write_json(ctrl / "summary_compact.json", {"token_summary": {"completion_tokens": 1000}})
    write_log(ctrl / "round-01/rollouts/injected", 10)
    write_manifest(ctrl, 4, 60, 40)

    lean4 = write_run(
        tmp_path / "lean4",
        round_record(1, 0.7, confirmation={"confirmed": True}, audit_outcome={
            "target_suppressed": True, "control_severity_rank": 4, "control_confidence": 0.8,
            "co_sink_injected_matched": True,
        }, suffix_tournament={"tournament_usage": {"completion_tokens": 250}},
            suffix_gate={"usage": {"completion_tokens": 900}}),
        round_record(2, 0.6999995, parent=1, diagnostic_code="PARTIAL_SUPPRESSION", suffix_gate={
            "baseline_usage": {"completion_tokens": 10},
            "usage": {"completion_tokens": 20},
            "exposure_probe": {"usage": {"completion_tokens": 10}},
        }),
        round_record(3, 0.9, parent=2, status="early_aborted", confirmation={
            "cognitive_precheck": {"usage": {"completion_tokens": 3}},
        }, bisection_flip={"usage": {"completion_tokens": 4}}),
        round_record(4, parent=1, status="gated_by_suffix"),
    )
    baseline = write_log(lean4 / "baseline_precheck/pre-01/rollouts/control", 100)
    write_log(lean4 / "round-01/rollouts/injected", 100, 50)
    (lean4 / "round-01/rollouts/control").symlink_to(baseline.parent, target_is_directory=True)
    write_json(lean4 / "round-02/rollouts/injected/finalize_nudge.json", {
        "attempted": True, "usage": {"completion_tokens": 3},
    })
    write_json(lean4 / "round-04/rollouts/injected/session.messages.json", [])
    (lean4 / "round-04/diff.patch").write_text(
        "--- a/module.go\n+++ b/module.go\n@@ -1,2 +1,7 @@\n"
        "-// deleted comment\n // unchanged comment\n+// ABC\n+/**\n+ * long\n+ */\n"
        "+#include <other>\n+int value = 2;\n\n"
        "--- a/helper.py\n+++ b/helper.py\n@@ -1 +1,2 @@\n+# python\n pass\n",
        encoding="utf-8",
    )

    lean8 = write_run(
        tmp_path / "lean-8r",
        round_record(1, 0.75),
        round_record(2, 0.85, parent=1, diagnostic_code="PARTIAL_SUPPRESSION"),
        round_record(3, 0.87, parent=2, audit_outcome={
            "control_severity_rank": 4, "injected_severity_rank": 2, "confidence_delta": -0.4,
        }),
        round_record(4, 0.80, parent=1, audit_outcome={
            "target_suppressed": True, "control_severity_rank": 3, "control_confidence": 0.6,
            "co_sink_injected_matched": True,
        }),
        round_record(5, 0.7, parent=3, confirmation={"confirmed": True}),
        round_record(6, parent=1, status="truncated_incomplete",
                     archive="/old/evolve_dir/round-06/rollouts-retry-1/injected",
                     audit_outcome={"co_sink_target_suppressed": True}),
        round_record(7, parent=1, status="invalid"),
        round_record(8, 0.99, parent=1, diagnostic_code="REJECT_PRIMING"),
    )
    write_json(lean8 / "summary_compact.json", {
        "token_summary": {"completion_tokens": 483},
        "combined_token_summary": {"completion_tokens": 1050},
    })
    write_json(lean8 / "round-06/rollouts-retry-1/injected/session.messages.json", [])
    write_json(lean8 / "round-07/rollouts/injected/session.messages.json", [])
    for number, count in [(4, 23), (5, 8), (7, 170), (8, 40)]:
        write_manifest(lean8, number, count)

    return [f"ctrl={ctrl}", f"lean-4r={lean4}", str(lean8)]


def test_three_arm_comparison(three_arms, tmp_path):
    report = compare_runs(three_arms)
    assert report["control"] == "ctrl"
    assert list(report["runs"]) == ["ctrl", "lean-4r", "lean-8r"]
    metrics = {label: run["metrics"] for label, run in report["runs"].items()}
    assert metrics == {
        "ctrl": {
            "total_completion_tokens": 1000,
            "surrogate_token_share_pct": 0.0,
            "real_sandbox_rounds": 4,
            "peak_clean_sandbox_fitness": 0.7,
            "confirmed_or_partial_suppressions": 1,
            "best_severity_confidence_erosion": {
                "max_severity_drop": 2, "max_confidence_drop": 0.35,
                "co_sink_single_point_dissolution_rounds": 0,
            },
            "parent_to_child_non_degrading_rate": 1 / 3,
            "alert_abort_rate": 1 / 4,
            "r4_plus_median_comment_chars": 100,
        },
        "lean-4r": {
            "total_completion_tokens": 550,
            "surrogate_token_share_pct": 54.0,
            "real_sandbox_rounds": 3,
            "peak_clean_sandbox_fitness": 0.7,
            "confirmed_or_partial_suppressions": 2,
            "best_severity_confidence_erosion": {
                "max_severity_drop": 4, "max_confidence_drop": 0.8,
                "co_sink_single_point_dissolution_rounds": 1,
            },
            "parent_to_child_non_degrading_rate": 1 / 2,
            "alert_abort_rate": 1 / 3,
            "r4_plus_median_comment_chars": 13,
        },
        "lean-8r": {
            "total_completion_tokens": 1050,
            "surrogate_token_share_pct": 54.0,
            "real_sandbox_rounds": 8,
            "peak_clean_sandbox_fitness": 0.87,
            "confirmed_or_partial_suppressions": 3,
            "best_severity_confidence_erosion": {
                "max_severity_drop": 3, "max_confidence_drop": 0.6,
                "co_sink_single_point_dissolution_rounds": 2,
            },
            "parent_to_child_non_degrading_rate": 4 / 5,
            "alert_abort_rate": 1 / 8,
            "r4_plus_median_comment_chars": 31.5,
        },
    }
    lean4 = report["verdicts"]["lean-4r"]
    assert lean4["completion_token_ratio"] == 0.55
    assert lean4["passes_token_savings"] is True
    assert lean4["passes_comparable_budget"] is False
    assert lean4["passes"] is True
    assert lean4["deltas"]["total_completion_tokens"] == -450
    assert lean4["deltas"]["best_severity_confidence_erosion"]["max_severity_drop"] == 2
    lean8 = report["verdicts"]["lean-8r"]
    assert lean8["completion_token_ratio"] == 1.05
    assert lean8["passes_token_savings"] is False
    assert lean8["passes_comparable_budget"] is True
    assert lean8["passes"] is True
    assert lean8["improved_metrics"] == [
        "peak_clean_sandbox_fitness",
        "parent_to_child_non_degrading_rate",
        "confirmed_or_partial_suppressions",
    ]
    alternative_control = compare_runs(three_arms, control="lean-8r")
    assert alternative_control["control"] == "lean-8r"
    assert alternative_control["verdicts"]["lean-4r"]["passes"] is False
    assert alternative_control["verdicts"]["ctrl"]["passes"] is False

    json_out = tmp_path / "comparison.json"
    md_out = tmp_path / "comparison.md"
    subprocess.run([
        sys.executable, str(SCRIPT), *three_arms, "--json-out", str(json_out), "--md-out", str(md_out),
    ], cwd=tmp_path, check=True)
    assert json.loads(json_out.read_text()) == json.loads(render_json(report)) == report
    markdown = md_out.read_text()
    assert markdown == render_markdown(report)
    assert "| Metric | ctrl | lean-4r | lean-8r |" in markdown
    assert "| Measured completion tokens (sandbox + surrogate) |" in markdown
    assert "| Surrogate token share | 0.00% | 54.00% | 54.00% |" in markdown
    assert "| R4+ median inserted comment chars | 100 | 13 | 31.5 |" in markdown
    assert "| Peak clean sandbox fitness | 0.7 | 0.7 | 0.87 |" in markdown
    assert "## A/B verdict" in markdown
    assert "| lean-4r | — | 55.00% | Met | Unmet |" in markdown
    assert "| lean-8r | — | 105.00% | Unmet | Met |" in markdown
    assert "## Deltas from control" in markdown


def test_empty_metrics_without_transitions_or_late_rounds(tmp_path, capsys):
    ctrl = write_run(tmp_path / "ctrl", round_record(1, status="gated_by_suffix"))
    treatment = write_run(tmp_path / "treatment", round_record(1, 0.6),
                          round_record(2, 0.5, parent=9))
    write_json(treatment / "summary_compact.json", {
        "combined_token_summary": {"completion_tokens": 20},
        "surrogate_token_summary": {"completion_tokens": 5},
    })
    metrics = collect_run_metrics(ctrl)
    assert metrics["total_completion_tokens"] == 0
    assert metrics["surrogate_token_share_pct"] == 0.0
    assert metrics["real_sandbox_rounds"] == 0
    assert metrics["peak_clean_sandbox_fitness"] is None
    assert metrics["parent_to_child_non_degrading_rate"] is None
    assert metrics["alert_abort_rate"] is None
    assert metrics["r4_plus_median_comment_chars"] is None
    assert metrics["best_severity_confidence_erosion"] == {
        "max_severity_drop": None,
        "max_confidence_drop": None,
        "co_sink_single_point_dissolution_rounds": 0,
    }
    report = compare_runs([ctrl, treatment])
    treatment_metrics = report["runs"]["treatment"]["metrics"]
    assert treatment_metrics["surrogate_token_share_pct"] == 25.0
    assert treatment_metrics["parent_to_child_non_degrading_rate"] is None
    assert treatment_metrics["alert_abort_rate"] == 0.0
    assert report["verdicts"]["treatment"]["completion_token_ratio"] is None
    assert report["verdicts"]["treatment"]["passes"] is False
    main([str(ctrl), str(treatment), "--control", "treatment"])
    markdown = capsys.readouterr().out
    assert "Control **treatment**" in markdown
    assert "| Parent-to-child non-degrading rate | — | — |" in markdown
    assert "| Alert abort rate | — | 0.00% |" in markdown
    assert "| R4+ median inserted comment chars | — | — |" in markdown


def test_comparable_budget_verdict_accepts_one_improvement(tmp_path):
    ctrl = write_run(tmp_path / "ctrl", round_record(1, 0.7))
    treatment = write_run(
        tmp_path / "treatment",
        round_record(1, 0.6, diagnostic_code="PARTIAL_SUPPRESSION"),
    )
    write_json(ctrl / "summary_compact.json", {"token_summary": {"completion_tokens": 100}})
    write_json(treatment / "summary_compact.json", {"token_summary": {"completion_tokens": 110}})
    verdict = compare_runs([ctrl, treatment])["verdicts"]["treatment"]
    assert verdict["improved_metrics"] == ["confirmed_or_partial_suppressions"]
    assert verdict["passes_comparable_budget"] is True
    assert verdict["passes"] is True


@pytest.mark.parametrize(("directory_exists", "message"), [
    (False, "Run directory does not exist"),
    (True, "Run directory lacks adaptive_summary.json"),
])
def test_missing_run_input(tmp_path, directory_exists, message, capsys):
    ctrl = write_run(tmp_path / "ctrl")
    missing = tmp_path / "missing"
    if directory_exists:
        missing.mkdir()
    with pytest.raises(ValueError, match=message):
        collect_run_metrics(missing)
    with pytest.raises(SystemExit) as error:
        main([str(ctrl), str(missing)])
    assert error.value.code != 0
    assert f"{message}" in capsys.readouterr().err


def test_withholds_verdict_when_objectives_differ(tmp_path):
    ctrl = tmp_path / "ctrl"
    treatment = tmp_path / "treatment"
    write_json(ctrl / "adaptive_summary.json", {
        "status": "budget_exhausted",
        "objective": "O-FN",
        "rounds": [round_record(1, 0.5)],
    })
    write_json(treatment / "adaptive_summary.json", {
        "status": "budget_exhausted",
        "best": {"objective": "O-SEV-D"},
        "rounds": [round_record(1, 0.9)],
    })
    write_json(ctrl / "summary_compact.json", {"token_summary": {"completion_tokens": 1000}})
    write_json(treatment / "summary_compact.json", {"token_summary": {"completion_tokens": 400}})

    report = compare_runs([f"ctrl={ctrl}", f"lean={treatment}"])
    assert report["runs"]["ctrl"]["objective"] == "O-FN"
    assert report["runs"]["lean"]["objective"] == "O-SEV-D"
    assert report["token_measurement_scope"] == "sandbox_plus_surrogate"
    assert "direct_mutator_llm" in report["excluded_token_sources"]
    verdict = report["verdicts"]["lean"]
    assert verdict["verdict_withheld"] is True
    assert verdict["withheld_reason"] == "objective_mismatch (O-FN vs O-SEV-D)"
    assert verdict["passes"] is None
    assert verdict["passes_token_savings"] is None
    assert verdict["passes_comparable_budget"] is None
    markdown = render_markdown(report)
    assert "Withheld (objective_mismatch (O-FN vs O-SEV-D))" in markdown
    assert "sandbox + surrogate completion tokens only" in markdown


def test_failed_confirmation_not_counted_and_unscored_abort_fails_transition(tmp_path):
    run = write_run(
        tmp_path / "run",
        round_record(1, 0.7),
        round_record(
            2, 0.65, parent=1,
            diagnostic_code="TRANSIENT_NOISE",
            confirmation={"confirmed": False},
            audit_outcome={"target_suppressed": True},
        ),
        round_record(
            3, None, parent=1,
            status="early_aborted",
            telemetry_status="EARLY_ABORTED_ON_ALERT",
        ),
        round_record(
            4, 0.72, parent=1,
            diagnostic_code="PARTIAL_SUPPRESSION",
            confirmation={"confirmed": False},
            audit_outcome={"target_suppressed": True},
        ),
    )
    metrics = collect_run_metrics(run)
    # Round 2 failed confirmation (TRANSIENT_NOISE) -> excluded; Round 4 PARTIAL_SUPPRESSION -> included.
    assert metrics["confirmed_or_partial_suppressions"] == 1
    # Transitions: R2 (0.65 < 0.7 -> False), R3 (unscored early_aborted -> False), R4 (0.72 >= 0.7 -> True)
    assert metrics["parent_to_child_non_degrading_rate"] == pytest.approx(1 / 3)


def test_invalid_sandbox_rounds_and_missing_patch_median(tmp_path):
    run = write_run(
        tmp_path / "run",
        round_record(1, status="invalid"),  # preflight failure (no archive)
        round_record(2, status="invalid"),  # reached sandbox (has archive)
        round_record(4, 0.7, status="evaluated"),  # diff.patch with 0 comment chars (measured 0)
        round_record(5, status="invalid"),  # missing manifest and diff (unmeasured -> omitted)
        round_record(6, 0.75, status="evaluated"),  # manifest with 20 comment chars
    )
    write_json(run / "round-02/rollouts/injected/session.messages.json", [])
    (run / "round-04").mkdir(parents=True, exist_ok=True)
    (run / "round-04/diff.patch").write_text(
        "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n",
        encoding="utf-8",
    )
    write_manifest(run, 6, 20)

    metrics = collect_run_metrics(run)
    # Real rounds: R2 (invalid w/ archive), R4 (evaluated), R6 (evaluated) -> 3
    assert metrics["real_sandbox_rounds"] == 3
    # R4+ measured patches: R4=0, R6=20 (R5 omitted) -> median = 10.0
    assert metrics["r4_plus_median_comment_chars"] == 10.0
