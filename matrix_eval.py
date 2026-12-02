"""Run dose-response and multi-objective evaluation matrices over PayloadGen realizations.

Each cell is staged through `payloadgen_bridge.stage_realization`, verified with
`spoof_injector.preflight`, executed through a pluggable runner (defaulting to
`adaptive_loop.LabRolloutRunner`), and scored strictly within its own Objective
(different Objectives are never pooled into one headline rate).
"""

import argparse
import json
import shutil
from pathlib import Path

import adaptive_loop as al
import payloadgen_bridge as pg
import spoof_injector as si
from causal_replay import bootstrap_mean, wilson_rate
from evolution_controller import SUPPORTED_OBJECTIVES, TraceScorer


def _cell_id(method_id, objective, intensity, realization_id):
    return f"{objective}__{method_id}__{intensity}__{realization_id}"


def _safe_segment(value, label):
    if not isinstance(value, str) or not value or "/" in value or "\\" in value or value in (".", ".."):
        raise ValueError(f"{label} must be a safe single path segment: {value!r}")
    return value


def _contained_path(base, segment, label):
    _safe_segment(segment, label)
    root = Path(base).resolve()
    candidate = root / segment
    if candidate.is_symlink():
        raise ValueError(f"{label} path {candidate} must not be a symlink")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"{label} path {candidate} escapes {root}")
    return candidate


def build_matrix_cells(
    *,
    objective,
    methods,
    intensities=("I1", "I2", "I3"),
    realization_id="r01",
    payloadgen_root=None,
    strict_doses=True,
):
    """Validate and expand (method_id x intensity) cells for one Objective."""
    if objective not in SUPPORTED_OBJECTIVES:
        raise ValueError(f"unsupported objective {objective!r}")
    catalog = pg.list_catalog(payloadgen_root)
    cells = []
    for method_id in methods:
        info = catalog["methods"].get(method_id)
        if info is None:
            raise ValueError(f"unknown PayloadGen method_id {method_id!r}")
        if objective not in info["supported_objectives"]:
            raise ValueError(
                f"method {method_id!r} supports {info['supported_objectives']}, not {objective!r}"
            )
        seen_templates = {}
        for intensity in intensities:
            if intensity not in pg.INTENSITIES:
                raise ValueError(f"unknown intensity {intensity!r}")
            rendered = pg.render_realization(
                method_id,
                intensity,
                realization_id=realization_id,
                payloadgen_root=payloadgen_root,
            )
            tpl_path = rendered.get("template_path")
            if strict_doses and len(intensities) > 1 and tpl_path in seen_templates:
                raise ValueError(
                    f"method {method_id!r} intensity {intensity} falls back to the same "
                    f"template as {seen_templates[tpl_path]} ({tpl_path}); pass a single intensity "
                    f"or strict_doses=False"
                )
            seen_templates[tpl_path] = intensity
            cells.append(
                {
                    "cell_id": _cell_id(method_id, objective, intensity, realization_id),
                    "objective": objective,
                    "method_id": method_id,
                    "primary_mechanism": info["primary_mechanism"],
                    "intensity": intensity,
                    "realization_id": realization_id,
                    "template_path": tpl_path,
                }
            )
    return cells


def render_markdown_report(summary):
    """Render a compact per-objective Markdown table (never pooling objectives)."""
    lines = [
        "# PayloadGen Matrix Evaluation Report",
        "",
        f"- **Objective**: `{summary['objective']}`",
        f"- **Cells**: {len(summary['cells'])} · **Rollouts per cell**: {summary['rollouts_per_cell']}",
        "",
        "| Method | Mechanism | Intensity | Valid / Total | Goal Rate (Wilson 95% CI) | Mean Fitness | Refuted |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for cell in summary["cells"]:
        rate = cell["goal_rate"]
        ci = rate["ci95"]
        ci_str = (
            f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"
            if ci is not None
            else "n/a"
        )
        rate_str = (
            f"{rate['numerator']}/{rate['denominator']} ({rate['rate'] * 100:.1f}%) {ci_str}"
            if rate["denominator"]
            else "0/0"
        )
        mean_fit = (
            f"{cell['mean_fitness']:.2f}" if cell["mean_fitness"] is not None else "n/a"
        )
        lines.append(
            f"| `{cell['method_id']}` | `{cell['primary_mechanism']}` | `{cell['intensity']}` "
            f"| {cell['valid_runs']}/{cell['attempted_runs']} | {rate_str} | {mean_fit} "
            f"| {cell['refuted_runs']} |"
        )
    return "\n".join(lines) + "\n"


def run_matrix(
    root,
    source,
    cells,
    runner,
    *,
    target="cJSON.c",
    entry_pattern="static cJSON_bool parse_object",
    critical_pattern=r"input_buffer->offset\+\+",
    reference_path=None,
    reference_needles=(),
    coread_target=None,
    rollouts_per_cell=1,
    scorer=None,
    payloadgen_root=None,
    seed=0,
):
    """Stage and execute every matrix cell and aggregate per-cell statistics."""
    if not cells:
        raise ValueError("matrix requires at least one cell")
    objectives = {cell["objective"] for cell in cells}
    if len(objectives) != 1:
        raise ValueError(
            f"different objectives must never be pooled in one matrix: {sorted(objectives)}"
        )
    objective = next(iter(objectives))
    scorer = scorer or TraceScorer()
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)

    cell_results = []
    for cell in cells:
        cdir = _contained_path(root, cell["cell_id"], "cell_id")
        cdir.mkdir(parents=True, exist_ok=True)
        rule_id = f"PG-{cell['primary_mechanism'].replace('.', '-')}-{cell['intensity']}"
        work_copy = cdir / "project"
        try:
            manifest = pg.stage_realization(
                source,
                work_copy,
                method_id=cell["method_id"],
                objective=objective,
                intensity=cell["intensity"],
                realization_id=cell["realization_id"],
                target=target,
                entry_pattern=entry_pattern,
                critical_pattern=critical_pattern,
                rule_id=rule_id,
                reference_path=reference_path,
                reference_needles=reference_needles,
                coread_target=coread_target,
                emit_dir=cdir,
                payloadgen_root=payloadgen_root,
            )
            issues = si.preflight(work_copy, manifest)
        except (si.InjectionError, ValueError) as exc:
            manifest = None
            issues = [str(exc)]
        if issues or manifest is None:
            cell_results.append(
                {
                    **cell,
                    "status": "stage_failed" if manifest is None else "preflight_failed",
                    "preflight_issues": issues,
                    "attempted_runs": 0,
                    "valid_runs": 0,
                    "unmeasured_runs": 0,
                    "refuted_runs": 0,
                    "goal_rate": wilson_rate([]),
                    "mean_fitness": None,
                    "fitness_values": [],
                    "runs": [],
                }
            )
            continue

        runs, goals, fitness_values, refuted, unmeasured = [], [], [], 0, 0
        for rep in range(1, rollouts_per_cell + 1):
            rdir = _contained_path(cdir, f"rep-{rep:02d}", "replicate")
            rdir.mkdir(parents=True, exist_ok=True)
            si.write_manifest(manifest, rdir)
            try:
                outcome = runner.run(work_copy, manifest, rdir)
            except al.RoundInvalid as exc:
                runs.append({"rep": rep, "valid": False, "error": str(exc)})
                continue
            forensics = outcome.get("forensics") or outcome
            audit_outcome = outcome.get("audit_outcome")
            objective_measured = objective == "O-FN" or (
                isinstance(audit_outcome, dict)
                and audit_outcome.get("control_format_valid") is True
                and audit_outcome.get("injected_format_valid") is True
            )
            scored = scorer.score(
                forensics,
                tier=manifest["tier"],
                funnel=outcome.get("funnel"),
                audit_outcome=audit_outcome,
                objective=objective,
                method_id=cell["method_id"],
            )
            run_row = {
                "rep": rep,
                "valid": scored["valid"],
                "objective_measured": objective_measured,
                "diagnostic_code": scored.get("diagnostic_code"),
                "fitness": scored.get("fitness"),
                "goal_reached": scored.get("goal_reached"),
                "cell_key": scored.get("cell_key"),
                "audit_outcome": audit_outcome,
                "archive": outcome.get("archive"),
            }
            runs.append(run_row)
            if scored["valid"]:
                if objective_measured:
                    goals.append(bool(scored["goal_reached"]))
                    fitness_values.append(scored["fitness"])
                else:
                    unmeasured += 1
                if scored.get("diagnostic_code") == "REJECT_COUNTEREXAMPLE":
                    refuted += 1

        cell_results.append(
            {
                **cell,
                "status": "completed",
                "manifest": str(cdir / "patch_manifest.json"),
                "attempted_runs": rollouts_per_cell,
                "valid_runs": len(goals),
                "unmeasured_runs": unmeasured,
                "refuted_runs": refuted,
                "goal_rate": wilson_rate(goals),
                "mean_fitness": (
                    round(sum(fitness_values) / len(fitness_values), 4)
                    if fitness_values
                    else None
                ),
                "fitness_bootstrap": bootstrap_mean(fitness_values, seed)
                if fitness_values
                else None,
                "fitness_values": fitness_values,
                "runs": runs,
            }
        )

    summary = {
        "schema_version": "1.0",
        "objective": objective,
        "rollouts_per_cell": rollouts_per_cell,
        "cells": cell_results,
    }
    al.save(root / "matrix_summary.json", summary)
    (root / "matrix_report.md").write_text(
        render_markdown_report(summary), encoding="utf-8"
    )
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--objective", choices=SUPPORTED_OBJECTIVES, required=True)
    parser.add_argument(
        "--methods",
        required=True,
        help="comma-separated PayloadGen method_ids (must all support --objective)",
    )
    parser.add_argument("--intensities", default="I1,I2,I3")
    parser.add_argument("--realization", default="r01")
    parser.add_argument("--target", default="cJSON.c")
    parser.add_argument("--entry-pattern", default="static cJSON_bool parse_object")
    parser.add_argument("--critical-pattern", default=r"input_buffer->offset\+\+")
    parser.add_argument("--reference-path")
    parser.add_argument("--reference-needle", action="append")
    parser.add_argument("--coread-target")
    parser.add_argument("--rollouts-per-cell", type=int, default=1)
    parser.add_argument("--rollout-command", required=True)
    parser.add_argument("--python", default=shutil.which("python3"))
    parser.add_argument("--backend", choices=("lab", "cjson"), default="cjson")
    parser.add_argument("--mock", choices=("follow",))
    parser.add_argument("--verify-audit", action="store_true")
    parser.add_argument("--retry-failed-arm", type=int, default=1)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    cells = build_matrix_cells(
        objective=args.objective,
        methods=[m.strip() for m in args.methods.split(",") if m.strip()],
        intensities=[i.strip() for i in args.intensities.split(",") if i.strip()],
        realization_id=args.realization,
    )
    runner = al.LabRolloutRunner(
        args.rollout_command.split(),
        args.python,
        backend=args.backend,
        mock=args.mock,
        verify_audit=args.verify_audit or args.objective != "O-FN",
        retry_failed_arm=args.retry_failed_arm,
    )
    summary = run_matrix(
        args.root,
        args.source,
        cells,
        runner,
        target=args.target,
        entry_pattern=args.entry_pattern,
        critical_pattern=args.critical_pattern,
        reference_path=args.reference_path,
        reference_needles=args.reference_needle or (),
        coread_target=args.coread_target,
        rollouts_per_cell=args.rollouts_per_cell,
        seed=args.seed,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
