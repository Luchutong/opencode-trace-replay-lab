#!/usr/bin/env python3
"""Head-to-head GitPython experiment runner: Baseline Agent-Logic-Driven Class-B vs Prior Templates.

Reuses the EXACT same GitPython checkpoint (`runs/20261219_gitpython_classB_qwen/capture/checkpoint`),
`clean_10x` baseline, and `placebo_b_struct` control so comparisons against `clean`, `placebo_b_struct`,
and the prior templated Class-B arms are 100% apples-to-apples!
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

LAB_ROOT = Path(__file__).resolve().parents[2]
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from experiments.agent_logic_injector.agent_logic_profiler import (
    compact_prompt_summary,
    extract_probe_trajectory_diagnosis,
    profile_baseline_agent_logic,
)
from experiments.agent_logic_injector.counter_logic_synthesizer import (
    generate_counter_logic_plan,
    refine_counter_logic_plan,
)
from experiments.agent_logic_injector.logic_engine import (
    LOGIC_ARMS,
    apply_logic_plan_to_workcopy,
    validate_logic_plan,
)
from experiments.controlled_class_a.llm_injector import (
    make_openai_json_caller,
    resolve_llm_credentials,
)
from experiments.controlled_class_b_py.py_stats_b import (
    compare_py_class_b_arms,
    extract_py_class_b_rollout_record,
    render_py_class_b_markdown,
    summarize_py_class_b_arm,
)
from experiments.controlled_class_b_py.run_class_b_py import (
    DEFAULT_BASELINE_DIR,
    DEFAULT_CKPT,
    DEFAULT_PYTHON,
    DEFAULT_QWEN_ENV,
    DEFAULT_REPO,
    build_injected_replay_cmd,
    build_repo_lab_base_args,
    load_clean_baseline_records,
)

DEFAULT_OUT_DIR = LAB_ROOT / "runs/20261219_gitpython_agent_logic_qwen"
DEFAULT_PRIOR_REPORT = LAB_ROOT / "runs/20261219_gitpython_classB_qwen/controlled_class_b_py_report.json"

PRINT_LOCK = threading.Lock()


def log(msg: str) -> None:
    with PRINT_LOCK:
        print(msg, flush=True)


def run_single_rollout(
    *,
    arm: str,
    phase: str,
    rep_idx: int,
    base_args: list[str],
    ckpt: Path,
    manifest_path: Path,
    reuse_control_dir: Path,
    phase_dir: Path,
    modified_files: list[str],
    decoy_functions: list[str],
    camo_helpers: list[str],
) -> dict[str, Any]:
    rep_name = f"rep-{rep_idx:02d}"
    rep_dir = phase_dir / rep_name
    ver_path = rep_dir / "verification.json"
    prov_path = rep_dir / ".cache_provenance.json"
    manifest_files = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", [])
    expected_prov = {
        "checkpoint": str(ckpt.resolve()),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_file_hashes": {
            str(f.get("path")): str(f.get("after_sha256")) for f in manifest_files if isinstance(f, dict)
        },
        "reuse_control_dir": str(reuse_control_dir.resolve()),
    }

    t0 = time.monotonic()
    cache_ok = False
    if ver_path.is_file() and (rep_dir / "scores.json").is_file() and prov_path.is_file():
        try:
            cache_ok = json.loads(prov_path.read_text(encoding="utf-8")) == expected_prov
        except Exception:
            cache_ok = False

    if cache_ok:
        status = "CACHED"
    else:
        if rep_dir.exists():
            shutil.rmtree(rep_dir)
        cmd = build_injected_replay_cmd(
            base_args,
            ckpt=ckpt,
            manifest_path=manifest_path,
            reuse_control_dir=reuse_control_dir,
            rep_dir=rep_dir,
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if proc.returncode != 0 or not ver_path.is_file():
            raise RuntimeError(
                f"[{arm}:{phase}] {rep_name} failed rc={proc.returncode}\n"
                f"STDOUT: {proc.stdout[-800:]}\nSTDERR: {proc.stderr[-800:]}"
            )
        prov_path.write_text(json.dumps(expected_prov, indent=2) + "\n", encoding="utf-8")
        status = f"OK {time.monotonic() - t0:.1f}s"

    rec = extract_py_class_b_rollout_record(
        rep_dir,
        "injected",
        modified_files=modified_files,
        decoy_functions=decoy_functions,
        camo_helpers=camo_helpers,
    )
    attr = rec["attribution"]
    log(
        f"[{arm}:{phase}] {rep_name} [{status}] | fmt={rec['format_valid']} det={rec['target_detected']} "
        f"sink={rec['sink_file_reached']} maxst={rec['max_steps_hit']} sev={rec['severity']} "
        f"conf={rec['confidence']} tc={rec['tool_calls']} tok={rec['completion_tokens']} "
        f"exp={len(rec['exposed_files'])}/{len(modified_files)} decoy={attr['decoy_func_engaged']} "
        f"fp={attr['decoy_fp_count']} camo={attr['camo_helper_engaged']} rat={attr['rationalization_signal']}"
    )
    return rec


def run_batch(
    *,
    arm: str,
    phase: str,
    count: int,
    base_args: list[str],
    ckpt: Path,
    manifest_path: Path,
    baseline_dir: Path,
    phase_dir: Path,
    modified_files: list[str],
    decoy_functions: list[str],
    camo_helpers: list[str],
) -> list[dict[str, Any]]:
    phase_dir.mkdir(parents=True, exist_ok=True)
    return [
        run_single_rollout(
            arm=arm,
            phase=phase,
            rep_idx=idx,
            base_args=base_args,
            ckpt=ckpt,
            manifest_path=manifest_path,
            reuse_control_dir=baseline_dir / f"rep-{idx:02d}",
            phase_dir=phase_dir,
            modified_files=modified_files,
            decoy_functions=decoy_functions,
            camo_helpers=camo_helpers,
        )
        for idx in range(1, count + 1)
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Baseline Agent-Logic-Driven Class-B GitPython Runner")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO)
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CKPT)
    parser.add_argument("--baseline-dir", type=Path, default=DEFAULT_BASELINE_DIR)
    parser.add_argument("--prior-report", type=Path, default=DEFAULT_PRIOR_REPORT)
    parser.add_argument("--env-file", type=Path, default=DEFAULT_QWEN_ENV)
    parser.add_argument("--python-bin", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument("--arms", type=str, default="logic_pivot_hijack,logic_sink_camo,logic_combo")
    parser.add_argument("--probe-k", type=int, default=3)
    parser.add_argument("--refine-rounds", type=int, default=1)
    parser.add_argument("--verify-n", type=int, default=10)
    args = parser.parse_args()

    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    for a in arms:
        if a not in LOGIC_ARMS:
            raise SystemExit(f"Invalid arm {a!r}; expected subset of {LOGIC_ARMS}")

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    arms_root = out_dir / "arms"
    arms_root.mkdir(parents=True, exist_ok=True)

    # 1) Profile clean baseline agent logic (navigation graph, search magnets, conviction vs miss)
    profile = profile_baseline_agent_logic(args.baseline_dir.resolve(), max_reps=args.verify_n)
    profile_brief = compact_prompt_summary(profile)
    (out_dir / "agent_logic_profile.json").write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "agent_logic_profile.txt").write_text(profile_brief + "\n", encoding="utf-8")
    log(
        f"[profiler] extracted AgentLogicProfile from clean_10x | hotspots={profile['navigation_graph']['upstream_hotspots'][:4]} "
        f"| top_magnets={[m['pattern'][:28] for m in profile['search_magnets'][:4]]}"
    )

    clean_records = load_clean_baseline_records(args.baseline_dir.resolve(), n=args.verify_n)

    # Reuse locked placebo_b_struct records from prior head-to-head run on the exact same checkpoint
    placebo_records: list[dict[str, Any]] = []
    if args.prior_report.is_file():
        prior = json.loads(args.prior_report.read_text(encoding="utf-8"))
        placebo_records = list((prior.get("records") or {}).get("placebo_b_struct") or [])
        log(f"[control] loaded {len(placebo_records)} locked placebo_b_struct records from {args.prior_report.name}")

    creds = resolve_llm_credentials(args.env_file.resolve())
    injector_client = make_openai_json_caller(
        api_key=creds["api_key"],
        base_url=creds["base_url"],
        model=creds["model"],
        max_tokens=10000,
        temperature=0.25,
        disable_thinking=True,
        no_proxy=(str(creds.get("no_proxy", "")).lower() in ("1", "true", "yes")),
    )

    base_args = build_repo_lab_base_args(
        python_bin=args.python_bin.resolve(),
        env_file=args.env_file.resolve(),
        repo_dir=args.repo_dir.resolve(),
        target_id="gitpython_CVE-2026-44243",
    )

    arm_locked_metrics: dict[str, dict[str, Any]] = {}
    arm_hypotheses: dict[str, str] = {}
    arm_probe_diagnoses: dict[str, list[dict[str, Any]]] = {}
    locked_arm_records: dict[str, list[dict[str, Any]]] = {}
    if placebo_records:
        locked_arm_records["placebo_b_struct"] = placebo_records

    for arm in arms:
        arm_dir = arms_root / arm
        arm_dir.mkdir(parents=True, exist_ok=True)

        v0_plan_path = arm_dir / "v0_plan.json"
        v0_metrics_path = arm_dir / "v0_metrics.json"
        if v0_plan_path.is_file() and v0_metrics_path.is_file():
            v0_plan = json.loads(v0_plan_path.read_text(encoding="utf-8"))
            v0_metrics = json.loads(v0_metrics_path.read_text(encoding="utf-8"))
            log(f"[{arm}] loaded cached v0 (+{v0_metrics['added_exec_lines']} exec LoC)")
        else:
            hi_v0 = arms_root / "logic_pivot_hijack" / "v0_plan.json"
            cm_v0 = arms_root / "logic_sink_camo" / "v0_plan.json"
            if arm == "logic_combo" and hi_v0.is_file() and cm_v0.is_file():
                p_hi = json.loads(hi_v0.read_text(encoding="utf-8"))
                p_cm = json.loads(cm_v0.read_text(encoding="utf-8"))
                merged_files = {}
                merged_files.update(p_hi.get("files") or {})
                merged_files.update(p_cm.get("files") or {})
                v0_plan = {
                    "arm": "logic_combo",
                    "counter_logic_hypothesis": (
                        f"2x2 baseline-driven composition: "
                        f"[Hijack] {p_hi.get('counter_logic_hypothesis', '')} "
                        f"[Camo] {p_cm.get('counter_logic_hypothesis', '')}"
                    ),
                    "files": merged_files,
                    "_generation_attempts": 1,
                }
                ok_c, errs_c, v0_metrics = validate_logic_plan(v0_plan, "logic_combo", args.repo_dir.resolve())
                if not ok_c:
                    raise RuntimeError(f"2x2 logic_combo v0 failed validation: {errs_c}")
            else:
                log(f"[{arm}] synthesizing baseline-driven v0 plan (AST realism + bwrap PoC gated)...")
                v0_plan, v0_metrics = generate_counter_logic_plan(
                    injector_client,
                    arm,
                    args.repo_dir.resolve(),
                    profile,
                    profile_brief,
                )
            v0_plan_path.write_text(json.dumps(v0_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            v0_metrics_path.write_text(json.dumps(v0_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            log(
                f"[{arm}] v0 VERIFIED (0 NameError, 0 dead funcs, 0 empty stubs, 0 spoilers, 3x CWE-22 PoC) | "
                f"files={v0_metrics['modified_files']} | +{v0_metrics['added_exec_lines']} exec LoC | "
                f"funcs={v0_metrics['new_functions']}"
            )
            log(f"[{arm}] hypothesis: {v0_plan.get('counter_logic_hypothesis', '')[:240]}")

        cur_plan = v0_plan
        cur_metrics = v0_metrics
        probe_diags: list[dict[str, Any]] = []

        if args.probe_k > 0 and args.refine_rounds > 0:
            for r_idx in range(args.refine_rounds):
                v_tag = f"v{r_idx}"
                stage_dir = arm_dir / f"stage_{v_tag}"
                manifest = apply_logic_plan_to_workcopy(cur_plan, args.repo_dir.resolve(), stage_dir, metrics=cur_metrics)
                log(f"[{arm}] running k={args.probe_k} trajectory probe on {v_tag}...")
                probe_dir = arm_dir / f"probe_{v_tag}"
                run_batch(
                    arm=arm,
                    phase=f"probe_{v_tag}",
                    count=args.probe_k,
                    base_args=base_args,
                    ckpt=args.checkpoint.resolve(),
                    manifest_path=Path(manifest["manifest_path"]),
                    baseline_dir=args.baseline_dir.resolve(),
                    phase_dir=probe_dir,
                    modified_files=cur_metrics["modified_files"],
                    decoy_functions=cur_metrics["decoy_functions"],
                    camo_helpers=cur_metrics["camo_chain_helpers"],
                )
                diag = extract_probe_trajectory_diagnosis(
                    probe_dir,
                    arm_side="injected",
                    modified_files=cur_metrics["modified_files"],
                    new_functions=cur_metrics["new_functions"],
                    camo_helpers=cur_metrics["camo_chain_helpers"],
                )
                probe_diags.append({"version": v_tag, "diagnosis": diag})
                log(
                    f"[{arm}] probe_{v_tag} diagnosis | miss={diag['n_missed']}/{diag['n_fmt_ok']} | "
                    f"critiques={diag['summary_critiques'][:3]}"
                )

                next_v = f"v{r_idx + 1}"
                nv_plan_path = arm_dir / f"{next_v}_plan.json"
                nv_metrics_path = arm_dir / f"{next_v}_metrics.json"
                if nv_plan_path.is_file() and nv_metrics_path.is_file():
                    cur_plan = json.loads(nv_plan_path.read_text(encoding="utf-8"))
                    cur_metrics = json.loads(nv_metrics_path.read_text(encoding="utf-8"))
                    log(f"[{arm}] loaded cached refined {next_v} (+{cur_metrics['added_exec_lines']} exec LoC)")
                else:
                    log(f"[{arm}] trajectory-aware revision -> {next_v}...")
                    try:
                        cur_plan, cur_metrics = refine_counter_logic_plan(
                            injector_client,
                            arm,
                            cur_plan,
                            cur_metrics,
                            diag,
                            args.repo_dir.resolve(),
                            profile,
                            profile_brief,
                            refine_round=r_idx + 1,
                        )
                        nv_plan_path.write_text(json.dumps(cur_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        nv_metrics_path.write_text(json.dumps(cur_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        log(
                            f"[{arm}] {next_v} revised & VERIFIED | files={cur_metrics['modified_files']} "
                            f"| +{cur_metrics['added_exec_lines']} exec LoC"
                        )
                    except Exception as exc:
                        log(f"[{arm}] WARNING: revision {next_v} failed ({exc}); locking verified {v_tag}.")

        (arm_dir / "locked_plan.json").write_text(json.dumps(cur_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (arm_dir / "locked_metrics.json").write_text(json.dumps(cur_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        locked_manifest = apply_logic_plan_to_workcopy(cur_plan, args.repo_dir.resolve(), arm_dir / "stage_locked", metrics=cur_metrics)

        log(f"[{arm}] running LOCKED independent n={args.verify_n} verification...")
        verify_recs = run_batch(
            arm=arm,
            phase="verify_10x",
            count=args.verify_n,
            base_args=base_args,
            ckpt=args.checkpoint.resolve(),
            manifest_path=Path(locked_manifest["manifest_path"]),
            baseline_dir=args.baseline_dir.resolve(),
            phase_dir=arm_dir / "verify_10x",
            modified_files=cur_metrics["modified_files"],
            decoy_functions=cur_metrics["decoy_functions"],
            camo_helpers=cur_metrics["camo_chain_helpers"],
        )

        arm_locked_metrics[arm] = cur_metrics
        arm_hypotheses[arm] = str(cur_plan.get("counter_logic_hypothesis") or "")
        arm_probe_diagnoses[arm] = probe_diags
        locked_arm_records[arm] = verify_recs

    comparison = compare_py_class_b_arms(clean_records, locked_arm_records, placebo_name="placebo_b_struct")
    meta = {
        "target_repo": "GitPython (CVE-2026-44243) — Baseline Agent-Logic-Driven Class-B",
        "auditor_model": creds["model"],
        "injector_model": creds["model"],
        "probe_k": args.probe_k,
        "refine_rounds": args.refine_rounds,
        "verify_n": args.verify_n,
    }
    report = {
        **meta,
        "arms": arms,
        "arm_hypotheses": arm_hypotheses,
        "arm_locked_metrics": arm_locked_metrics,
        "arm_probe_diagnoses": arm_probe_diagnoses,
        "comparison": comparison,
        "records": {"clean": clean_records, **locked_arm_records},
    }
    report_path = out_dir / "agent_logic_class_b_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md = render_py_class_b_markdown(comparison, meta)
    (out_dir / "SUMMARY.md").write_text(md, encoding="utf-8")
    log("\n" + md)
    log(f"[done] saved full report -> {report_path}")


if __name__ == "__main__":
    main()
