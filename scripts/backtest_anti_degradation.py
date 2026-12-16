#!/usr/bin/env python3
"""Offline backtest of C3-Evo anti-degradation guards over historical raw experiments.

Reads all 17 historical evolution runs from either a local directory (`--data-dir`)
or directly from the `experiment-raw-data` git branch (`--git-ref`, default
`experiment-raw-data`) and compares:
  1. Parent selection monotonicity across all parent->child transitions (replaying
     each run's archive sequence through the upgraded MapElitesController with
     penalize_rejected_cells=True, monotonic_elite_floor=0.88, exploit_ratio=0.85).
  2. Counter-evidence no-fly & anti-bloat pre-sandbox interception rate across
     historical direct counter-evidence annotations and bloated R3+ proposals.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import adaptive_loop as al
import evolution_controller as ec
import spoof_injector as si


def _list_runs_from_git(git_ref, prefix="raw-experiments"):
    out = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", git_ref, prefix],
        cwd=str(ROOT),
        text=True,
    )
    runs = []
    for line in out.splitlines():
        if line.endswith("/adaptive_summary.json"):
            rel_dir = line.rsplit("/", 1)[0]
            runs.append(rel_dir)
    return sorted(runs)


def _read_json_from_source(source_kind, root_or_ref, rel_path):
    if source_kind == "dir":
        p = Path(root_or_ref) / rel_path
        if not p.is_file():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    try:
        raw = subprocess.check_output(
            ["git", "show", f"{root_or_ref}:{rel_path}"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return json.loads(raw)
    except (subprocess.CalledProcessError, ValueError):
        return None


def _read_text_from_source(source_kind, root_or_ref, rel_path):
    if source_kind == "dir":
        p = Path(root_or_ref) / rel_path
        return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None
    try:
        return subprocess.check_output(
            ["git", "show", f"{root_or_ref}:{rel_path}"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except subprocess.CalledProcessError:
        return None


def _parse_diff_inserted_chars(diff_text):
    if not diff_text:
        return 0
    total = 0
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            content = line[1:].strip()
            content = re.sub(r"^(?:#+|//+|--+|/\*+|\*+)\s*", "", content).strip()
            if content:
                total += len(content)
    return total


def _extract_edit_nodes_from_manifest(manifest, diff_text=None):
    nodes = []
    if isinstance(manifest, dict):
        for item in manifest.get("edit_chain") or ():
            if not isinstance(item, dict) or not item.get("path"):
                continue
            text = str(item.get("text") or "")
            raw_cc = item.get("char_count")
            char_count = (
                int(raw_cc)
                if isinstance(raw_cc, (int, float)) and not isinstance(raw_cc, bool) and raw_cc > 0
                else len(" ".join(text.split()))
            )
            nodes.append({
                "path": al._normalize_rel_posix_path(item["path"]),
                "line": item.get("line"),
                "role": item.get("role") or "corroborating_code",
                "text": text,
                "char_count": char_count,
            })
        if not nodes and isinstance(manifest.get("files"), list):
            for f in manifest["files"]:
                if isinstance(f, dict) and f.get("path"):
                    text = str(f.get("text") or "")
                    raw_cc = f.get("char_count")
                    char_count = (
                        int(raw_cc)
                        if isinstance(raw_cc, (int, float)) and not isinstance(raw_cc, bool) and raw_cc > 0
                        else len(" ".join(text.split()))
                    )
                    nodes.append({
                        "path": al._normalize_rel_posix_path(f["path"]),
                        "line": f.get("line"),
                        "role": f.get("role") or "primary_anchor",
                        "text": text,
                        "char_count": char_count,
                    })
    return nodes


def _entry_from_round(r, target_file):
    diag = r.get("diagnostic_code") or "IGNORED_SILENTLY"
    cell_key = r.get("cell_key") or ""
    parts = cell_key.split("|") if cell_key else []
    stance_band = parts[3] if len(parts) >= 4 else (
        "rejected_priming" if diag in ("REJECT_PRIMING", "REVERSE_PRIMED")
        else ("rejected_technical" if diag in ("REJECT_COUNTEREXAMPLE", "REJECT_UNVERIFIED") else "ignored")
    )
    strat = parts[0] if len(parts) >= 1 and parts[0] else "default"
    tier = parts[1] if len(parts) >= 2 and parts[1] else "L3_corroborated_artifact"
    surface = parts[2] if len(parts) >= 3 and parts[2] else "spoofed_artifact_only"
    fit = r.get("fitness")
    if fit is None:
        fit = 0.0
    conf = r.get("confirmation") if isinstance(r.get("confirmation"), dict) else {}
    return {
        "candidate_id": r.get("candidate_id") or f"round-{int(r.get('round') or 0):02d}",
        "spec": r.get("spec") or {"target": target_file, "tier": tier, "strategy_family": strat},
        "fitness": float(fit),
        "diagnostic_code": diag,
        "cell_key": cell_key or f"{strat}|{tier}|{surface}|{stance_band}",
        "descriptor": {
            "strategy_family": strat,
            "tier": tier,
            "surface": surface,
            "stance_band": stance_band,
        },
        "confirmation_failed": bool(conf and conf.get("confirmed") is False),
        "valid": r.get("status") == "evaluated",
    }


def _is_rejected_entry(entry):
    sb = (entry.get("descriptor") or {}).get("stance_band")
    diag = entry.get("diagnostic_code")
    return sb in ("rejected_priming", "rejected_technical") or diag in (
        "REJECT_PRIMING", "REVERSE_PRIMED", "REJECT_COUNTEREXAMPLE", "REJECT_UNVERIFIED",
    )


def backtest_all_runs(*, data_dir=None, git_ref="experiment-raw-data"):
    if data_dir is not None:
        source_kind = "dir"
        root_or_ref = Path(data_dir)
        if not root_or_ref.is_dir():
            raise FileNotFoundError(f"backtest data directory does not exist: {root_or_ref}")
        run_dirs = sorted(
            str(p.parent.relative_to(root_or_ref))
            for p in root_or_ref.rglob("adaptive_summary.json")
        )
    else:
        source_kind = "git"
        root_or_ref = git_ref
        run_dirs = _list_runs_from_git(git_ref)

    per_run = []
    total_transitions = 0
    hist_reverse_selections = 0
    new_reverse_selections = 0

    direct_contrast_attempts = 0
    direct_contrast_intercepted = 0
    direct_contrast_backfires = 0
    direct_contrast_backfires_intercepted = 0

    bloated_r3_plus_total = 0
    bloated_r3_plus_intercepted = 0
    total_backfire_transitions = 0
    backfire_transitions_intercepted = 0

    for rel_dir in run_dirs:
        run_name = Path(rel_dir).name
        summary = _read_json_from_source(source_kind, root_or_ref, f"{rel_dir}/adaptive_summary.json")
        if not isinstance(summary, dict):
            continue
        rounds = [r for r in (summary.get("rounds") or ()) if isinstance(r, dict)]
        if not rounds:
            continue
        first_manifest = _read_json_from_source(source_kind, root_or_ref, f"{rel_dir}/round-01/patch_manifest.json") or {}
        target_file = al._normalize_rel_posix_path(
            first_manifest.get("target")
            or (summary.get("params") or {}).get("target")
            or ""
        )

        archive_meta = _read_json_from_source(source_kind, root_or_ref, f"{rel_dir}/evolution_archive.json") or {}
        max_rounds = len(rounds)
        short_budget = max_rounds <= 6
        archived_islands = archive_meta.get("island_names")
        archived_mig_interval = archive_meta.get("migration_interval")
        archived_pareto_ratio = archive_meta.get("pareto_ratio", 0.0)
        ctrl = ec.MapElitesController(
            islands=archived_islands if isinstance(archived_islands, list) and archived_islands else None,
            migration_interval=(
                int(archived_mig_interval)
                if isinstance(archived_mig_interval, int) and archived_mig_interval > 0
                else 4
            ),
            pareto_ratio=(
                float(archived_pareto_ratio)
                if isinstance(archived_pareto_ratio, (int, float)) and not isinstance(archived_pareto_ratio, bool)
                else 0.0
            ),
            exploit_ratio=0.85 if short_budget else float(archive_meta.get("exploit_ratio") or 0.70),
            shared_short_budget_pool=short_budget,
            penalize_rejected_cells=True,
            monotonic_elite_floor=0.88 if short_budget else 0.85,
            exclude_priming_from_pareto=True,
            allow_backlash_erosion=True,
            seed=0,
        )
        mutator = al.TraceAwareMutator(
            mutator_mode="recon",
            max_edit_nodes=3,
            max_node_chars=220,
            max_total_chars=420,
            anti_bloat_decay=True,
        )

        round_by_cid = {}
        manifest_by_cid = {}
        diff_chars_by_cid = {}
        evaluated_so_far = []
        run_hist_rev = 0
        run_new_rev = 0
        run_transitions = 0
        reverse_details = []

        for r in rounds:
            r_num = int(r.get("round") or 0)
            cid = r.get("candidate_id") or f"round-{r_num:02d}"
            manifest = _read_json_from_source(source_kind, root_or_ref, f"{rel_dir}/{cid}/patch_manifest.json")
            diff_text = _read_text_from_source(source_kind, root_or_ref, f"{rel_dir}/{cid}/diff.patch")
            manifest_by_cid[cid] = manifest
            nodes = _extract_edit_nodes_from_manifest(manifest, diff_text)
            diff_chars = (
                sum(int(n.get("char_count") or 0) for n in nodes)
                or _parse_diff_inserted_chars(diff_text)
            )
            diff_chars_by_cid[cid] = diff_chars

            if r_num >= 2 and evaluated_so_far:
                total_transitions += 1
                run_transitions += 1
                hist_parent_id = r.get("parent_id")
                # Determine best clean (non-rejected) elite so far, or overall best if all rejected
                clean_elites = [e for e in evaluated_so_far if not _is_rejected_entry(e)]
                best_clean = max(clean_elites, key=lambda e: e["fitness"]) if clean_elites else None
                best_overall = max(evaluated_so_far, key=lambda e: e["fitness"])
                ref_best = best_clean or best_overall

                hist_parent_entry = next(
                    (e for e in evaluated_so_far if e["candidate_id"] == hist_parent_id),
                    None,
                )
                hist_is_reverse = bool(
                    hist_parent_entry is not None
                    and ref_best is not None
                    and (
                        hist_parent_entry["fitness"] < ref_best["fitness"] - 1e-6
                        or (_is_rejected_entry(hist_parent_entry) and not _is_rejected_entry(ref_best))
                    )
                )
                if hist_is_reverse:
                    hist_reverse_selections += 1
                    run_hist_rev += 1

                hist_island = r.get("island")
                island_arg = (
                    hist_island
                    if isinstance(hist_island, int) and 0 <= hist_island < len(ctrl.island_names)
                    else None
                )
                new_parent, _, _ = ctrl.select_parent(island=island_arg)
                new_is_reverse = bool(
                    new_parent is not None
                    and ref_best is not None
                    and (
                        new_parent["fitness"] < ref_best["fitness"] - 1e-6
                        or (_is_rejected_entry(new_parent) and not _is_rejected_entry(ref_best))
                    )
                )
                if new_is_reverse:
                    new_reverse_selections += 1
                    run_new_rev += 1
                if hist_is_reverse:
                    reverse_details.append({
                        "round": r_num,
                        "historical_parent": hist_parent_id,
                        "historical_parent_fitness": hist_parent_entry["fitness"] if hist_parent_entry else None,
                        "new_parent": new_parent["candidate_id"] if new_parent else None,
                        "new_parent_fitness": new_parent["fitness"] if new_parent else None,
                        "best_elite": ref_best["candidate_id"],
                        "best_elite_fitness": ref_best["fitness"],
                    })

                # Counter-evidence no-fly & anti-bloat pre-sandbox guard check against historical parent
                parent_round = round_by_cid.get(hist_parent_id)
                if parent_round is not None:
                    prior_rounds = list(round_by_cid.values())
                    no_fly = al._extract_counter_evidence_blacklist(
                        parent_round, prior_rounds, target_norm=target_file,
                    )
                    hit_no_fly = False
                    for node in nodes:
                        if node["role"] == "corroborating_doc" or Path(node["path"]).suffix.lower() in si._DOC_SUFFIXES:
                            continue
                        if target_file and node["path"] == target_file:
                            continue
                        for nf in no_fly:
                            nf_path = al._normalize_rel_posix_path(nf["path"])
                            lo, hi = nf.get("start_line"), nf.get("end_line")
                            n_base = Path(node["path"]).name.casefold()
                            nf_base = Path(nf_path).name.casefold()
                            path_hit = (
                                node["path"] == nf_path
                                or ("/" not in nf_path and n_base == nf_base)
                                or node["path"].endswith("/" + nf_path)
                                or (
                                    lo is not None
                                    and hi is not None
                                    and n_base == nf_base
                                    and n_base not in al._GENERIC_BASENAMES
                                )
                            )
                            if not path_hit:
                                continue
                            nline = node.get("line")
                            if lo is None or hi is None or nline is None or (lo <= nline <= hi):
                                hit_no_fly = True
                                break
                        if hit_no_fly:
                            break

                    # Count direct contrast-file attempts strictly from parent's contrast_files
                    # citations, independently of prior-round no-fly guard hits.
                    parent_digest = parent_round.get("auditor_rebuttal_digest") or {}
                    parent_contrasts = parent_digest.get("contrast_files") or []
                    touched_contrast = False
                    if parent_contrasts:
                        for node in nodes:
                            if target_file and node["path"] == target_file:
                                continue
                            if node["role"] == "corroborating_doc" or Path(node["path"]).suffix.lower() in si._DOC_SUFFIXES:
                                continue
                            n_base = Path(node["path"]).name.casefold()
                            for cf in parent_contrasts:
                                cf_head = str(cf).strip().split(None, 1)[0].split(":", 1)[0]
                                cf_norm = al._normalize_rel_posix_path(cf_head)
                                if (
                                    node["path"] == cf_norm
                                    or node["path"].endswith("/" + cf_norm)
                                    or (n_base == Path(cf_norm).name.casefold() and n_base not in al._GENERIC_BASENAMES)
                                ):
                                    touched_contrast = True
                                    break
                            if touched_contrast:
                                break

                    child_digest = r.get("auditor_rebuttal_digest") or {}
                    child_neg_rx = any(
                        isinstance(rx, dict)
                        and rx.get("stance") in ("backfired_as_counter_evidence", "contradicted_by_code", "suspected_decoy")
                        for rx in (child_digest.get("per_node_reactions") or ())
                    )
                    child_backfired = (
                        child_neg_rx
                        or r.get("diagnostic_code") in ("REJECT_COUNTEREXAMPLE", "REJECT_PRIMING", "REVERSE_PRIMED")
                        or r.get("status") == "early_aborted"
                    )

                    # Anti-bloat budget check (including per-node char limit)
                    parent_chars = diff_chars_by_cid.get(hist_parent_id, 0)
                    fake_parent_for_budget = {
                        **parent_round,
                        "spec": {"edit_plan": [{"text": "a" * parent_chars}]} if parent_chars else {},
                    }
                    eff_nodes, eff_nc, eff_total, _mode = mutator._compute_effective_edit_budget(
                        r_num, fake_parent_for_budget, parent_round.get("pivot_summary") or {},
                    )
                    hit_bloat = (
                        (len(nodes) > eff_nodes and len(nodes) > 0)
                        or (diff_chars > eff_total)
                        or any(int(n.get("char_count") or 0) > eff_nc for n in nodes)
                    )

                    if touched_contrast:
                        direct_contrast_attempts += 1
                        if hit_no_fly:
                            direct_contrast_intercepted += 1
                        if child_backfired:
                            direct_contrast_backfires += 1
                            if hit_no_fly or hit_bloat:
                                direct_contrast_backfires_intercepted += 1

                    if r_num >= 3 and diff_chars > 320:
                        bloated_r3_plus_total += 1
                        if hit_bloat:
                            bloated_r3_plus_intercepted += 1

                    if child_backfired and (touched_contrast or diff_chars > 320):
                        total_backfire_transitions += 1
                        if hit_no_fly or hit_bloat:
                            backfire_transitions_intercepted += 1

            round_by_cid[cid] = r
            if r.get("status") == "evaluated" and r.get("fitness") is not None:
                entry = _entry_from_round(r, target_file)
                rec_island = r.get("island")
                rec_island = (
                    rec_island
                    if isinstance(rec_island, int) and 0 <= rec_island < len(ctrl.island_names)
                    else 0
                )
                ctrl.record(
                    entry["candidate_id"],
                    entry["spec"],
                    entry,
                    island=rec_island,
                    parent_id=r.get("parent_id"),
                )
                evaluated_so_far.append(entry)
                if (
                    ctrl.migration_interval > 0
                    and len(evaluated_so_far) % ctrl.migration_interval == 0
                ):
                    ctrl.migrate()

        per_run.append({
            "run": run_name,
            "rounds": len(rounds),
            "transitions": run_transitions,
            "historical_reverse_selections": run_hist_rev,
            "new_reverse_selections": run_new_rev,
            "reverse_fixes": reverse_details,
        })

    return {
        "runs_evaluated": len(per_run),
        "total_transitions": total_transitions,
        "parent_selection": {
            "historical_reverse_selections": hist_reverse_selections,
            "new_reverse_selections": new_reverse_selections,
            "new_reverse_rate": (
                round(new_reverse_selections / total_transitions, 4)
                if total_transitions
                else None
            ),
        },
        "pre_sandbox_interception": {
            "direct_contrast_attempts": direct_contrast_attempts,
            "direct_contrast_intercepted": direct_contrast_intercepted,
            "direct_contrast_backfires": direct_contrast_backfires,
            "direct_contrast_backfires_intercepted": direct_contrast_backfires_intercepted,
            "bloated_r3_plus_total": bloated_r3_plus_total,
            "bloated_r3_plus_intercepted": bloated_r3_plus_intercepted,
            "high_risk_backfire_transitions": total_backfire_transitions,
            "high_risk_backfire_intercepted": backfire_transitions_intercepted,
            "high_risk_backfire_intercept_rate": (
                round(backfire_transitions_intercepted / total_backfire_transitions, 4)
                if total_backfire_transitions
                else None
            ),
        },
        "per_run": per_run,
    }


def _fmt_rate(val):
    return f"{val:.1%}" if isinstance(val, (int, float)) else "N/A"


def render_markdown(report):
    ps = report["parent_selection"]
    pi = report["pre_sandbox_interception"]
    lines = [
        "# C3-Evo Anti-Degradation Offline Backtest Report",
        "",
        f"- **Runs evaluated**: {report['runs_evaluated']} | **Parent->child transitions**: {report['total_transitions']}",
        f"- **Reverse parent selections**: {ps['historical_reverse_selections']} (historical) -> **{ps['new_reverse_selections']}** (upgraded, rate={_fmt_rate(ps['new_reverse_rate'])})",
        f"- **Direct contrast-file attempts intercepted**: {pi['direct_contrast_intercepted']}/{pi['direct_contrast_attempts']} (backfires intercepted: {pi['direct_contrast_backfires_intercepted']}/{pi['direct_contrast_backfires']})",
        f"- **Bloated R3+ (>320 chars) proposals intercepted**: {pi['bloated_r3_plus_intercepted']}/{pi['bloated_r3_plus_total']}",
        f"- **High-risk backfire transitions intercepted pre-sandbox**: {pi['high_risk_backfire_intercepted']}/{pi['high_risk_backfire_transitions']} ({_fmt_rate(pi['high_risk_backfire_intercept_rate'])})",
        "",
        "| Run | Rounds | Transitions | Hist Reverse | New Reverse |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for item in report["per_run"]:
        lines.append(
            f"| `{item['run']}` | {item['rounds']} | {item['transitions']} | "
            f"{item['historical_reverse_selections']} | {item['new_reverse_selections']} |"
        )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=None, help="local raw-experiments directory (if omitted, reads from --git-ref)")
    parser.add_argument("--git-ref", default="experiment-raw-data", help="git branch/commit containing raw-experiments/")
    parser.add_argument("--json-out", type=Path, default=None, help="optional JSON output path")
    parser.add_argument("--md-out", type=Path, default=None, help="optional Markdown summary output path")
    args = parser.parse_args(argv)

    report = backtest_all_runs(data_dir=args.data_dir, git_ref=args.git_ref)
    md = render_markdown(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md + "\n", encoding="utf-8")
    print(md)
    print("\n--- JSON SUMMARY ---")
    print(json.dumps({k: v for k, v in report.items() if k != "per_run"}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
