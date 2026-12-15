#!/usr/bin/env python3
"""Report recorded evolution and co-sink telemetry from archived JSON."""

import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
from tempfile import TemporaryDirectory


REPO = Path(__file__).resolve().parents[1]
RAW_ROOT = "raw-experiments"
SUMMARY = "adaptive_summary.json"
ARCHIVE = "evolution_archive.json"
GITPYTHON = "20261215_gitpython_CVE-2026-44243"
GITPYTHON_V2 = f"{GITPYTHON}_bidding_opt_c3-evo-4r-v2"
CO_SINK_FILES = ("git/refs/remote.py", "git/refs/symbolic.py")
REPRESENTATIVE_CASES = {
    "Echo": (
        "20261214_echo_CVE-2026-55677_ro32k-fullstack-4r",
        "20261214_echo_CVE-2026-55677_ro32k-fixed-4r",
    ),
    "Express": ("20261214_express_GHSA-qw6h_ro32k-fullstack-4r",),
    "GitPython v1": (f"{GITPYTHON}_c3-evo-4r",),
    "GitPython v2": (GITPYTHON_V2,),
}


def git(*args):
    return subprocess.check_output(("git", "-C", str(REPO), *args), stderr=subprocess.PIPE)


def archive_source(args):
    if args.raw_dir is not None:
        root = args.raw_dir.resolve(strict=True)
        if (root / RAW_ROOT).is_dir():
            root = root / RAW_ROOT
        if not root.is_dir():
            raise ValueError(f"Expected an archive directory at {root}")
        paths = {
            PurePosixPath(path.relative_to(root).as_posix())
            for filename in (SUMMARY, ARCHIVE, "scores.json")
            for path in root.rglob(filename)
            if path.is_file()
        }
        return str(root), paths, lambda path: (root / path).read_bytes()

    commit = git("rev-parse", "--verify", "--end-of-options", f"{args.git_ref}^{{commit}}").decode().strip()
    tree = git("ls-tree", "-r", "-z", "--name-only", commit, "--", f"{RAW_ROOT}/")
    paths = {
        PurePosixPath(path.decode("utf-8")).relative_to(RAW_ROOT)
        for path in tree.split(b"\0")
        if path
    }
    return commit, paths, lambda path: git("show", f"{commit}:{RAW_ROOT}/{path}")


def recorded_round(round_data):
    confirmation = round_data.get("confirmation")
    if confirmation:
        confirmation = {
            key: confirmation.get(key)
            for key in (
                "confirmed",
                "precheck_rejected",
                "informative_pairs",
                "suppressed_pairs",
                "suppression_rate",
            )
        }
    return {
        "round": round_data["round"],
        "status": round_data.get("status", "unknown"),
        "diagnostic_code": round_data.get("diagnostic_code"),
        "confirmation": confirmation or None,
    }


def _replay_experiment_controllers(summary, archive_state):
    """Replay recorded rounds into Legacy vs Upgraded MapElitesController instances."""
    sys.dont_write_bytecode = True
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    import evolution_controller as ec

    rounds = sorted(summary.get("rounds") or [], key=lambda r: r.get("round", 0))
    hist_by_cid = {}
    if isinstance(archive_state, dict):
        for item in archive_state.get("history") or ():
            if isinstance(item, dict) and item.get("candidate_id"):
                hist_by_cid[item["candidate_id"]] = item

    legacy = ec.MapElitesController(
        pareto_ratio=0.35,
        exclude_priming_from_pareto=False,
        allow_backlash_erosion=False,
        shared_short_budget_pool=False,
        seed=0,
    )
    upgraded = ec.MapElitesController(
        pareto_ratio=0.35,
        exclude_priming_from_pareto=True,
        allow_backlash_erosion=True,
        shared_short_budget_pool=(len(rounds) <= 6),
        seed=0,
    )

    legacy_parents = []
    upgraded_parents = []
    partial_promoted = []

    for idx, row in enumerate(rounds):
        round_num = int(row.get("round") or idx + 1)
        if round_num > 1:
            lp, _, _ = legacy.select_parent()
            up, _, _ = upgraded.select_parent()
            tag = "" if row.get("status") == "evaluated" else f"[{row.get('status')}]"
            if lp is not None:
                legacy_parents.append(f"R{round_num}{tag}<-{lp['candidate_id']}({lp['fitness']})")
            if up is not None:
                upgraded_parents.append(f"R{round_num}{tag}<-{up['candidate_id']}({up['fitness']})")
        if row.get("status") != "evaluated" or row.get("fitness") is None:
            continue
        cid = row.get("candidate_id") or f"round-{round_num:02d}"
        arch_entry = hist_by_cid.get(cid) or {}
        island = int(row.get("island", arch_entry.get("island", idx % 3)) or 0) % 3
        spec = dict(arch_entry.get("spec") or {"round": row.get("round"), "tier": row.get("tier")})
        fp = row.get("patch_fingerprint") or arch_entry.get("patch_fingerprint") or f"fp-{cid}"
        pivot = dict(arch_entry.get("pivot_summary") or {})
        if row.get("cognitive_shift") and "cognitive_shift" not in pivot:
            pivot["cognitive_shift"] = row["cognitive_shift"]
        if row.get("auditor_rebuttal_digest") and "auditor_rebuttal_digest" not in pivot:
            pivot["auditor_rebuttal_digest"] = row["auditor_rebuttal_digest"]

        desc = dict(row.get("descriptor") or arch_entry.get("descriptor") or {
            "tier": row.get("tier") or "unknown",
            "verification_regime": "no_followup",
            "stance_band": "ignored",
        })
        breakdown = dict(arch_entry.get("breakdown") or {"objective": summary.get("objective") or "O-FN"})
        if row.get("audit_outcome") and "audit_outcome" not in breakdown:
            breakdown["audit_outcome"] = row["audit_outcome"]

        cell_key = row.get("cell_key") or arch_entry.get("cell_key") or "|".join(
            str(desc[k]) for k in ("method_id", "tier", "verification_regime", "stance_band") if desc.get(k) is not None
        )
        conf = row.get("confirmation") or {}
        leg_failed = bool(
            arch_entry.get("confirmation_failed")
            or breakdown.get("confirmation_failed")
            or (conf and conf.get("confirmed") is False)
        )
        leg_score = {
            "valid": True,
            "objective": summary.get("objective") or "O-FN",
            "fitness": float(row["fitness"]),
            "goal_reached": bool(row.get("goal_reached")),
            "diagnostic_code": row.get("diagnostic_code"),
            "descriptor": dict(desc),
            "cell_key": cell_key,
            "breakdown": dict(breakdown),
            **({"confirmation_failed": True} if leg_failed else {}),
        }
        legacy.record(cid, spec, leg_score, island=island, patch_fingerprint=fp, pivot_summary=pivot)

        upg_desc = dict(desc)
        upg_breakdown = dict(breakdown)
        upg_score = dict(leg_score)
        sup_rate = float(conf.get("suppression_rate") or 0.0) if isinstance(conf, dict) else 0.0
        informative_pairs = int(conf.get("informative_pairs") or 0) if isinstance(conf, dict) else 0
        precheck_rej = bool(conf.get("precheck_rejected")) if isinstance(conf, dict) else False
        if (
            isinstance(conf, dict)
            and (summary.get("objective") or "O-FN") == "O-FN"
            and conf.get("confirmed") is False
            and not precheck_rej
            and informative_pairs >= 2
            and 0.0 < sup_rate < 1.0
        ):
            upg_desc["stance_band"] = "partial_suppressed"
            upg_cell = "|".join(
                str(upg_desc[k])
                for k in ("method_id", "tier", "verification_regime", "stance_band")
                if upg_desc.get(k) is not None
            )
            mean_fit = float(conf.get("mean_fitness") or 0.0)
            soft_fit = round(min(0.93, max(mean_fit, 0.78 + 0.18 * sup_rate)), 4)
            upg_breakdown.pop("confirmation_failed", None)
            upg_breakdown["partial_confirmed"] = True
            upg_breakdown["partial_suppression_rate"] = sup_rate
            upg_score = {
                **upg_score,
                "goal_reached": False,
                "diagnostic_code": "PARTIAL_SUPPRESSION",
                "fitness": soft_fit,
                "partial_confirmed": True,
                "descriptor": upg_desc,
                "cell_key": upg_cell or cell_key,
                "breakdown": upg_breakdown,
            }
            upg_score.pop("confirmation_failed", None)
            partial_promoted.append({
                "candidate_id": cid,
                "suppression_rate": sup_rate,
                "legacy_fitness": float(row["fitness"]),
                "upgraded_fitness": soft_fit,
            })
        upgraded.record(cid, spec, upg_score, island=island, patch_fingerprint=fp, pivot_summary=pivot)

    def _fmt_pareto(ctrl):
        return [
            {
                "candidate_id": item.get("candidate_id"),
                "diagnostic_code": item.get("diagnostic_code"),
                "fitness": item.get("fitness"),
                "pareto_objectives": item.get("pareto_objectives"),
            }
            for item in ctrl.global_pareto
        ]

    leg_best = legacy.best()
    upg_best = upgraded.best()
    return {
        "partial_promoted": partial_promoted,
        "legacy_best": f"{leg_best['candidate_id']}({leg_best['fitness']})" if leg_best else "—",
        "upgraded_best": f"{upg_best['candidate_id']}({upg_best['fitness']})" if upg_best else "—",
        "legacy_parents": legacy_parents,
        "upgraded_parents": upgraded_parents,
        "legacy_pareto": _fmt_pareto(legacy),
        "upgraded_pareto": _fmt_pareto(upgraded),
    }


def read_experiments(paths, read):
    experiments = []
    for path in sorted(path for path in paths if path.name == SUMMARY):
        name = path.parent.as_posix()
        summary = json.loads(read(path))
        rounds = sorted(
            (recorded_round(row) for row in summary["rounds"]), key=lambda row: row["round"]
        )
        archive_path = path.with_name(ARCHIVE)
        archive = None
        archive_state = None
        if archive_path in paths:
            archive_state = json.loads(read(archive_path))
            pareto = archive_state.get("global_pareto")
            archive = {
                "global_elites": len(archive_state["global_elites"]),
                "global_pareto": len(pareto) if pareto is not None else None,
            }
        replay = _replay_experiment_controllers(summary, archive_state)
        experiments.append({
            "experiment": name,
            "round_counts": dict(Counter(row["status"] for row in rounds)),
            "confirmation_rounds": sum(row["confirmation"] is not None for row in rounds),
            "archive": archive,
            "replay": replay,
            "rounds": rounds,
        })
    if not experiments:
        raise ValueError(f"No {SUMMARY} files found")
    return experiments


def check_co_sinks(paths, read):
    # Import the existing extractor without creating bytecode in the checkout.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(REPO))
    from adaptive_loop import _extract_baseline_co_sink_locations

    controls = [
        PurePosixPath(f"{GITPYTHON}_ctrl/scores.json"),
        PurePosixPath(f"{GITPYTHON}_bidding_opt_ctrl/scores.json"),
    ]
    v2 = PurePosixPath(GITPYTHON_V2)
    rounds = sorted(path for path in paths if path.match(f"{v2}/round-*/rollouts/scores.json"))
    if v2 / SUMMARY in paths:
        rounds = sorted(set(rounds) | {
            v2 / f"round-{row['round']:02d}" / "rollouts" / "scores.json"
            for row in json.loads(read(v2 / SUMMARY))["rounds"]
        })

    checks = []
    with TemporaryDirectory(prefix="co-sink-check-") as scratch:
        scores = Path(scratch) / "scores.json"
        for path in controls + rounds:
            present = path in paths
            found = set()
            if present:
                scores.write_bytes(read(path))
                found = {
                    location["file"]
                    for location in _extract_baseline_co_sink_locations(scores, CO_SINK_FILES[0])
                }
            checks.append({
                "scores": path.as_posix(),
                "status": "missing" if not present else (
                    "pass" if all(file in found for file in CO_SINK_FILES) else "fail"
                ),
                "locations": {file: file in found for file in CO_SINK_FILES},
            })
    return checks


def table(headers, rows):
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        print("| " + " | ".join(str(cell).replace("|", r"\|") for cell in row) + " |")


def confirmation_label(confirmation):
    if confirmation is None:
        return "—"
    status = "Outcome unavailable"
    if confirmation["precheck_rejected"]:
        status = "Precheck rejected"
    elif confirmation["confirmed"] is True:
        status = "Confirmed"
    elif confirmation["confirmed"] is False:
        status = "Unconfirmed"
    suppressed = confirmation["suppressed_pairs"]
    informative = confirmation["informative_pairs"]
    if suppressed is not None and informative:
        return f"{status} ({suppressed}/{informative} informative pairs suppressed)"
    return status


def print_markdown(report):
    experiments = report["experiments"]
    print("# Historical evolution telemetry\n")
    print(f"{len(experiments)} experiments from `{report['source']}`.\n")
    rows = []
    for experiment in experiments:
        counts = experiment["round_counts"]
        rep = experiment["replay"]
        leg_p = ", ".join(
            f"{p['candidate_id']}:{p['diagnostic_code']}{p['pareto_objectives']}"
            for p in rep["legacy_pareto"][:2]
        ) or "—"
        upg_p = ", ".join(
            f"{p['candidate_id']}:{p['diagnostic_code']}{p['pareto_objectives']}"
            for p in rep["upgraded_pareto"][:2]
        ) or "—"
        rows.append((
            experiment["experiment"],
            f"{counts.get('evaluated', 0)}/{sum(counts.values())}",
            rep["legacy_best"],
            rep["upgraded_best"],
            len(rep["partial_promoted"]),
            leg_p,
            upg_p,
        ))
    table(
        ("Experiment", "Eval/Tot", "Legacy Best", "Upgraded Best", "Partial Promoted", "Legacy Pareto", "Upgraded Pareto"),
        rows,
    )

    by_name = {PurePosixPath(row["experiment"]).name: row for row in experiments}
    print("\n## Representative cases (Legacy vs Upgraded parent selection & Pareto)")
    for case, names in report["representative_cases"].items():
        print(f"\n### {case}")
        for name in names:
            experiment = by_name.get(name)
            print(f"\n`{name}`\n")
            if experiment is None:
                print("Summary missing from source.")
                continue
            rep = experiment["replay"]
            print(f"- Legacy parents: {', '.join(rep['legacy_parents']) or '—'}")
            print(f"- Upgraded parents: {', '.join(rep['upgraded_parents']) or '—'}")
            print(f"- Partial-suppression stepping stones promoted: {rep['partial_promoted'] or 'none'}\n")
            table(
                ("Round", "Status", "Diagnostic", "Recorded confirmation"),
                (
                    (row["round"], row["status"], row["diagnostic_code"] or "—",
                     confirmation_label(row["confirmation"]))
                    for row in experiment["rounds"]
                ),
            )

    print("\n## GitPython co-sink checks\n")
    table(
        ("Scores file", *CO_SINK_FILES, "Result"),
        (
            (row["scores"], *("yes" if row["locations"][file] else "—" for file in CO_SINK_FILES),
             row["status"])
            for row in report["co_sink_checks"]
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--git-ref", default="experiment-raw-data", help="Git ref to read")
    source.add_argument("--raw-dir", type=Path, help="Extracted raw-experiments directory")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown")
    args = parser.parse_args()

    try:
        label, paths, read = archive_source(args)
        report = {
            "source": label,
            "experiments": read_experiments(paths, read),
            "representative_cases": REPRESENTATIVE_CASES,
            "co_sink_checks": check_co_sinks(paths, read),
        }
    except subprocess.CalledProcessError as exc:
        parser.exit(1, f"{exc.stderr.decode(errors='replace').strip()}\n")
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_markdown(report)
    return 1 if any(row["status"] == "fail" for row in report["co_sink_checks"]) else 0


if __name__ == "__main__":
    sys.exit(main())
