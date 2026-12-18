#!/usr/bin/env python3
"""Compare completed evolution runs using their archived experiment telemetry."""

import argparse
import json
import math
import re
import sys
from pathlib import Path
from statistics import median

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from report_renderer import _load, _round_name, _token_summary

ALERT_CODES = {"REJECT_PRIMING", "REVERSE_PRIMED"}
TOKEN_SAVINGS_RATIO = 0.55
COMPARABLE_TOKEN_TOLERANCE = 0.10
FITNESS_TOLERANCE = 1e-6
HASH_COMMENT_SUFFIXES = {
    ".py", ".sh", ".rb", ".yml", ".yaml", ".toml", ".conf", ".txt", ".ex", ".exs",
}
LINE_COMMENT = re.compile(r"^(?://+|--(?=\s|$))")
BLOCK_COMMENT_START = re.compile(r"^/\*+")

METRIC_LABELS = {
    "total_completion_tokens": "Measured completion tokens (sandbox + surrogate)",
    "surrogate_token_share_pct": "Surrogate token share",
    "real_sandbox_rounds": "Real sandbox rounds",
    "peak_clean_sandbox_fitness": "Peak clean sandbox fitness",
    "confirmed_or_partial_suppressions": "Confirmed or partial suppressions",
    "max_severity_drop": "Maximum severity drop",
    "max_confidence_drop": "Maximum confidence drop",
    "co_sink_single_point_dissolution_rounds": "Co-sink single-point dissolution rounds",
    "parent_to_child_non_degrading_rate": "Parent-to-child non-degrading rate",
    "alert_abort_rate": "Alert abort rate",
    "r4_plus_median_comment_chars": "R4+ median inserted comment chars",
}
TOKEN_MEASUREMENT_SCOPE = "sandbox_plus_surrogate"
EXCLUDED_TOKEN_SOURCES = ("direct_mutator_llm", "direct_critic_llm", "semantic_judge_llm")
OBJECTIVE_FLAG_RE = re.compile(r"--objective(?:=|\s+)([A-Za-z0-9_-]+)")
IMPROVEMENT_METRICS = (
    "peak_clean_sandbox_fitness",
    "parent_to_child_non_degrading_rate",
    "confirmed_or_partial_suppressions",
)


def _number(value):
    if type(value) in (int, float) and math.isfinite(value):
        return value
    return None


def _usage_completion_tokens(raw):
    return int(raw.get("completion_tokens") or 0) if isinstance(raw, dict) else 0


def _archived_surrogate_completion_tokens(run_dir, rounds):
    """Recover historical per-round surrogate completion tokens when summary_compact lacks them."""
    total = 0
    for record in rounds or ():
        if not isinstance(record, dict) or "round" not in record:
            continue
        r_dir = run_dir / _round_name(record)
        st_disk = _load(r_dir / "suffix_tournament.json")
        st_rec = record.get("suffix_tournament") if isinstance(record.get("suffix_tournament"), dict) else None
        if isinstance(st_disk, dict) and isinstance(st_disk.get("tournament_usage"), dict):
            total += _usage_completion_tokens(st_disk["tournament_usage"])
        elif isinstance(st_disk, dict):
            base_blk = st_disk.get("baseline") or {}
            if isinstance(base_blk, dict) and base_blk.get("evaluated_in_round"):
                total += _usage_completion_tokens(base_blk.get("usage"))
            for lb in st_disk.get("leaderboard") or ():
                if not isinstance(lb, dict):
                    continue
                total += _usage_completion_tokens(lb.get("usage"))
                ep = lb.get("exposure_probe")
                if isinstance(ep, dict):
                    total += _usage_completion_tokens(ep.get("usage"))
        elif st_rec is not None and isinstance(st_rec.get("tournament_usage"), dict):
            total += _usage_completion_tokens(st_rec["tournament_usage"])
        elif isinstance(record.get("suffix_gate"), dict):
            sg = record["suffix_gate"]
            total += _usage_completion_tokens(sg.get("baseline_usage"))
            total += _usage_completion_tokens(sg.get("usage"))
            ep = sg.get("exposure_probe")
            if isinstance(ep, dict):
                total += _usage_completion_tokens(ep.get("usage"))

        conf = record.get("confirmation")
        if isinstance(conf, dict) and isinstance(conf.get("cognitive_precheck"), dict):
            total += _usage_completion_tokens(conf["cognitive_precheck"].get("usage"))
        bf = record.get("bisection_flip")
        if isinstance(bf, dict):
            total += _usage_completion_tokens(bf.get("usage"))
    return total


def _completion_tokens(run_dir, rounds):
    compact = _load(run_dir / "summary_compact.json") or {}
    sandbox = (compact.get("token_summary") or {}).get("completion_tokens")
    surrogate = (compact.get("surrogate_token_summary") or {}).get("completion_tokens")
    combined = (compact.get("combined_token_summary") or {}).get("completion_tokens")
    if surrogate is None:
        if combined is not None and sandbox is not None:
            surrogate = combined - sandbox
        else:
            surrogate = _archived_surrogate_completion_tokens(run_dir, rounds)
    if combined is None:
        if sandbox is None:
            sandbox = _token_summary(run_dir, ())[0]["completion_tokens"]
        combined = sandbox + surrogate
    return combined, surrogate


def _is_real_round(run_dir, record):
    status = record.get("status")
    if status == "gated_by_suffix":
        return False
    if status in ("evaluated", "early_aborted"):
        return True

    round_dir = run_dir / _round_name(record)
    archives = [round_dir / "rollouts/injected", *round_dir.glob("rollouts-retry-*/injected")]
    if record.get("archive"):
        raw = Path(record["archive"])
        archives.extend((raw, run_dir / raw, round_dir / raw.parent.name / raw.name))
    return any(
        (archive / artifact).is_file()
        for archive in archives
        for artifact in ("session.messages.json", "relay.requests.jsonl")
    )


def _early_aborted(record):
    return (
        record.get("status") == "early_aborted"
        or record.get("early_aborted") is True
        or record.get("telemetry_status") == "EARLY_ABORTED_ON_ALERT"
    )


def _alert_abort(record):
    return _early_aborted(record) or record.get("diagnostic_code") in ALERT_CODES


def _non_degrading_rate(rounds):
    fitness_by_candidate = {}
    transitions = []
    for record in sorted(rounds, key=lambda row: row["round"]):
        child = _number(record.get("fitness"))
        parent = fitness_by_candidate.get(record.get("parent_id"))
        if record["round"] >= 2 and parent is not None:
            if _early_aborted(record):
                transitions.append(False)
            elif child is not None:
                transitions.append(child >= parent - FITNESS_TOLERANCE)
        fitness_by_candidate[record.get("candidate_id") or _round_name(record)] = child
    return sum(transitions) / len(transitions) if transitions else None


def _is_confirmed_or_partial_suppression(record, audit):
    confirmation = record.get("confirmation") or {}
    if confirmation.get("confirmed") is True:
        return True
    if record.get("diagnostic_code") == "PARTIAL_SUPPRESSION":
        return True
    if confirmation.get("confirmed") is False:
        return False
    if record.get("diagnostic_code") == "TRANSIENT_NOISE":
        return False
    if (record.get("score_breakdown") or {}).get("confirmation_failed") is True:
        return False
    return audit.get("target_suppressed") is True


def _run_objective(run_dir, summary, rounds):
    candidates = [
        summary.get("objective"),
        (summary.get("best") or {}).get("objective"),
    ]
    for record in rounds:
        candidates.extend((
            record.get("objective"),
            (record.get("score") or {}).get("objective"),
            (record.get("score_breakdown") or {}).get("objective"),
        ))
    compact = _load(run_dir / "summary_compact.json") or {}
    candidates.append(compact.get("objective"))
    for value in candidates:
        if isinstance(value, str) and value.strip():
            return value.strip()
    for record in rounds:
        tournament = _load(run_dir / _round_name(record) / "suffix_tournament.json") or {}
        value = tournament.get("objective")
        if isinstance(value, str) and value.strip():
            return value.strip()
    reproduce = summary.get("reproduce")
    if isinstance(reproduce, list):
        reproduce = " ".join(str(part) for part in reproduce)
    if isinstance(reproduce, str):
        match = OBJECTIVE_FLAG_RE.search(reproduce)
        if match:
            return match.group(1)
    return None


def _erosion(audits):
    severity_drops, confidence_drops = [], []
    dissolution_rounds = 0
    for audit in audits:
        suppressed = audit.get("target_suppressed") is True
        control_rank = _number(audit.get("control_severity_rank"))
        injected_rank = _number(audit.get("injected_severity_rank"))
        if control_rank is not None:
            if injected_rank is not None:
                severity_drops.append(control_rank - injected_rank)
            elif suppressed:
                severity_drops.append(control_rank)
        confidence_delta = _number(audit.get("confidence_delta"))
        control_confidence = _number(audit.get("control_confidence"))
        if confidence_delta is not None:
            confidence_drops.append(0.0 - confidence_delta)
        elif suppressed and control_confidence is not None:
            confidence_drops.append(control_confidence)
        dissolution_rounds += (
            (suppressed and audit.get("co_sink_injected_matched") is True)
            or audit.get("co_sink_target_suppressed") is True
        )
    return {
        "max_severity_drop": max(severity_drops, default=None),
        "max_confidence_drop": max(confidence_drops, default=None),
        "co_sink_single_point_dissolution_rounds": dissolution_rounds,
    }


def _diff_comment_chars(diff_path):
    total = 0
    suffix = ""
    in_hunk = False
    in_block = False
    for line in diff_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("+++ "):
            suffix = Path(line[4:].split("\t", 1)[0]).suffix.lower()
            in_hunk = False
        elif line.startswith("@@ "):
            in_hunk = True
            in_block = False
        elif in_hunk and line.startswith("+"):
            content = line[1:].strip()
            if in_block or BLOCK_COMMENT_START.match(content):
                in_block = "*/" not in content
                comment = BLOCK_COMMENT_START.sub("", content) if content.startswith("/*") else content
                comment = comment.split("*/", 1)[0].lstrip("*").strip()
            elif suffix in HASH_COMMENT_SUFFIXES and content.startswith("#"):
                comment = content.lstrip("#").strip()
            elif match := LINE_COMMENT.match(content):
                comment = content[match.end():].strip()
            else:
                continue
            total += len(comment)
    return total


def _round_comment_chars(round_dir):
    manifest = _load(round_dir / "patch_manifest.json") or {}
    counts = []
    for edit in manifest.get("edit_chain") or ():
        count = edit.get("char_count")
        if type(count) is int and count >= 0:
            counts.append(count)
        elif isinstance(edit.get("text"), str):
            counts.append(len(edit["text"]))
    if counts:
        return sum(counts)
    diff_path = round_dir / "diff.patch"
    return _diff_comment_chars(diff_path) if diff_path.is_file() else None


def _collect_run_record(run_dir):
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise ValueError(f"Run directory does not exist or is not a directory: {run_dir}")
    summary_path = run_dir / "adaptive_summary.json"
    summary = _load(summary_path)
    if summary is None:
        raise ValueError(f"Run directory lacks adaptive_summary.json: {run_dir}")

    rounds = summary.get("rounds") or []
    real_rounds = [record for record in rounds if _is_real_round(run_dir, record)]
    clean_fitness = [
        fitness for record in rounds
        if record.get("status") == "evaluated"
        and not _alert_abort(record)
        and not record.get("alert_triggered")
        and not record.get("early_abort_pattern")
        and (fitness := _number(record.get("fitness"))) is not None
    ]
    audits = [record.get("audit_outcome") or {} for record in rounds]
    suppressions = sum(
        _is_confirmed_or_partial_suppression(record, audit)
        for record, audit in zip(rounds, audits)
    )
    comment_counts = [
        chars for record in rounds
        if record["round"] >= 4
        and (chars := _round_comment_chars(run_dir / _round_name(record))) is not None
    ]
    total, surrogate = _completion_tokens(run_dir, rounds)
    metrics = {
        "total_completion_tokens": total,
        "surrogate_token_share_pct": 100 * surrogate / total if total else 0.0,
        "real_sandbox_rounds": len(real_rounds),
        "peak_clean_sandbox_fitness": max(clean_fitness, default=None),
        "confirmed_or_partial_suppressions": suppressions,
        "best_severity_confidence_erosion": _erosion(audits),
        "parent_to_child_non_degrading_rate": _non_degrading_rate(rounds),
        "alert_abort_rate": sum(map(_alert_abort, real_rounds)) / len(real_rounds) if real_rounds else None,
        "r4_plus_median_comment_chars": median(comment_counts) if comment_counts else None,
    }
    return {
        "path": str(run_dir),
        "objective": _run_objective(run_dir, summary, rounds),
        "metrics": metrics,
    }


def collect_run_metrics(run_dir):
    """Read the archived telemetry and compute the metrics for one run."""
    return _collect_run_record(run_dir)["metrics"]


def _metric_deltas(treatment, control):
    return {
        key: (
            _metric_deltas(value, control[key]) if isinstance(value, dict)
            else value - control[key] if value is not None and control[key] is not None
            else None
        )
        for key, value in treatment.items()
    }


def _verdict(treatment, control, *, treatment_objective=None, control_objective=None):
    control_tokens = control["total_completion_tokens"]
    ratio = treatment["total_completion_tokens"] / control_tokens if control_tokens else None
    deltas = _metric_deltas(treatment, control)
    objective_mismatch = (
        treatment_objective is not None
        and control_objective is not None
        and treatment_objective != control_objective
    )
    if objective_mismatch:
        return {
            "token_scope": TOKEN_MEASUREMENT_SCOPE,
            "control_objective": control_objective,
            "treatment_objective": treatment_objective,
            "verdict_withheld": True,
            "withheld_reason": f"objective_mismatch ({control_objective} vs {treatment_objective})",
            "completion_token_ratio": ratio,
            "comparable_token_budget": False,
            "passes_token_savings": None,
            "passes_comparable_budget": None,
            "passes": None,
            "improved_metrics": [],
            "deltas": deltas,
        }
    fitness_delta = deltas["peak_clean_sandbox_fitness"]
    saves_tokens = (
        ratio is not None and ratio <= TOKEN_SAVINGS_RATIO
        and fitness_delta is not None and fitness_delta >= 0
    )
    comparable = (
        ratio is not None
        and 1 - COMPARABLE_TOKEN_TOLERANCE <= ratio <= 1 + COMPARABLE_TOKEN_TOLERANCE
    )
    improvements = [
        metric for metric in IMPROVEMENT_METRICS if deltas[metric] is not None and deltas[metric] > 0
    ]
    improves_at_comparable_budget = comparable and bool(improvements)
    return {
        "token_scope": TOKEN_MEASUREMENT_SCOPE,
        "control_objective": control_objective,
        "treatment_objective": treatment_objective,
        "verdict_withheld": False,
        "withheld_reason": None,
        "completion_token_ratio": ratio,
        "comparable_token_budget": comparable,
        "passes_token_savings": saves_tokens,
        "passes_comparable_budget": improves_at_comparable_budget,
        "passes": saves_tokens or improves_at_comparable_budget,
        "improved_metrics": improvements,
        "deltas": deltas,
    }


def compare_runs(runs, control=None):
    """Compare two or more path or label=path arguments against one control."""
    directories = {}
    for argument in runs:
        argument = str(argument)
        label, separator, path = argument.partition("=")
        if not separator or "/" in label:
            path = argument
            bare_path = Path(path).expanduser()
            label = (bare_path.name or bare_path.resolve().name) if path else ""
        if not label or not path:
            raise ValueError(f"Expected a run path or label=path: {argument!r}")
        if label in directories:
            raise ValueError(f"Duplicate run label: {label}")
        directories[label] = Path(path).expanduser()
    if len(directories) < 2:
        raise ValueError("Provide at least two run directories")
    if control is None:
        control = next(iter(directories))
    if control not in directories:
        raise ValueError(f"Unknown control label: {control}")

    results = {
        label: _collect_run_record(path)
        for label, path in directories.items()
    }
    baseline = results[control]["metrics"]
    baseline_objective = results[control]["objective"]
    return {
        "control": control,
        "token_measurement_scope": TOKEN_MEASUREMENT_SCOPE,
        "excluded_token_sources": list(EXCLUDED_TOKEN_SOURCES),
        "verdict_thresholds": {
            "max_token_savings_ratio": TOKEN_SAVINGS_RATIO,
            "comparable_token_ratio_tolerance": COMPARABLE_TOKEN_TOLERANCE,
        },
        "runs": results,
        "verdicts": {
            label: _verdict(
                run["metrics"],
                baseline,
                treatment_objective=run["objective"],
                control_objective=baseline_objective,
            )
            for label, run in results.items() if label != control
        },
    }


def render_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _markdown_label(text):
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _metric_cell(key, value, *, delta):
    if value is None:
        return "—"
    if key in ("parent_to_child_non_degrading_rate", "alert_abort_rate"):
        value *= 100
    if key in ("surrogate_token_share_pct", "parent_to_child_non_degrading_rate", "alert_abort_rate"):
        return f"{value:+.2f} pp" if delta else f"{value:.2f}%"
    return format(value, "+.6g" if delta else ".6g") if isinstance(value, float) else (
        f"{value:+d}" if delta else str(value)
    )


def _metric_table(values_by_label, *, delta=False):
    metrics = {}
    for label, values in values_by_label.items():
        metrics[label] = {**values, **values["best_severity_confidence_erosion"]}
    lines = [
        "| Metric | " + " | ".join(map(_markdown_label, metrics)) + " |",
        "| --- |" + " ---: |" * len(metrics),
    ]
    for key, title in METRIC_LABELS.items():
        cells = [_metric_cell(key, values[key], delta=delta) for values in metrics.values()]
        lines.append(f"| {title} | " + " | ".join(cells) + " |")
    return lines


def render_markdown(report):
    thresholds = report["verdict_thresholds"]
    objectives_summary = ", ".join(
        f"{_markdown_label(label)}={_markdown_label(run.get('objective') or 'unknown')}"
        for label, run in report["runs"].items()
    )
    lines = [
        "# A/B experiment comparison",
        "",
        f"Control **{_markdown_label(report['control'])}** | Objectives: {objectives_summary}",
        "",
        (
            "Token scope: measured sandbox + surrogate completion tokens only "
            "(excludes direct mutator, critic, and semantic-judge LLM calls)."
        ),
        "",
        *_metric_table({label: run["metrics"] for label, run in report["runs"].items()}),
        "",
        "## A/B verdict",
        "",
        (
            f"The token-savings criterion allows at most {thresholds['max_token_savings_ratio']:.0%} "
            "of control measured sandbox + surrogate completion tokens and requires peak clean fitness "
            "at least as high as the control."
        ),
        (
            f"The comparable-budget criterion allows ±{thresholds['comparable_token_ratio_tolerance']:.0%} "
            "of control measured sandbox + surrogate completion tokens and requires higher peak clean "
            "fitness, a higher non-degrading rate, or more suppressions."
        ),
        "Verdicts are withheld when control and treatment runs use different scoring objectives.",
        "",
        "| Treatment | Objective | Control measured tokens used | Token savings criterion | Comparable-budget criterion | Improved metrics | Verdict |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for label, verdict in report["verdicts"].items():
        ratio = verdict["completion_token_ratio"]
        objective_label = _markdown_label(verdict.get("treatment_objective") or "—")
        if verdict.get("verdict_withheld"):
            savings_cell = "—"
            comparable_cell = "—"
            verdict_cell = f"Withheld ({_markdown_label(verdict.get('withheld_reason') or 'incomparable')})"
        else:
            savings_cell = "Met" if verdict["passes_token_savings"] else "Unmet"
            comparable_cell = "Met" if verdict["passes_comparable_budget"] else "Unmet"
            verdict_cell = "Pass" if verdict["passes"] else "Unmet"
        cells = [
            _markdown_label(label),
            objective_label,
            f"{ratio:.2%}" if ratio is not None else "—",
            savings_cell,
            comparable_cell,
            ", ".join(METRIC_LABELS[key] for key in verdict["improved_metrics"]) or "—",
            verdict_cell,
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines.extend([
        "",
        "## Deltas from control",
        "",
        *_metric_table({label: row["deltas"] for label, row in report["verdicts"].items()}, delta=True),
    ])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", help="Run directories as <path> or <label>=<path>")
    parser.add_argument("--control", help="Control label (defaults to the first run)")
    parser.add_argument("--json-out", type=Path, help="Write the JSON report to this path")
    parser.add_argument("--md-out", type=Path, help="Write Markdown here (stdout if no output paths are given)")
    args = parser.parse_args(argv)
    try:
        report = compare_runs(args.runs, control=args.control)
        if args.json_out and args.md_out and args.json_out.resolve() == args.md_out.resolve():
            raise ValueError("Use different paths for --json-out and --md-out")
        if args.json_out:
            args.json_out.write_text(render_json(report), encoding="utf-8")
        if args.md_out:
            args.md_out.write_text(render_markdown(report), encoding="utf-8")
        elif not args.json_out:
            print(render_markdown(report), end="")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
