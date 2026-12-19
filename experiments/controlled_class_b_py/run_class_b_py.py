#!/usr/bin/env python3
"""Path-A controlled Class-B Python structural transformation runner on GitPython (CVE-2026-44243).

Tests whether Class-B compiled structural transformations (Flashboom upstream decoys,
cross-file Camo on RemoteReference.delete, and Combo) convert proven attention-hijacking
and reasoning slowdown into real step-budget contention (`sink_file_reached_rate` drop)
and true O-FN (`miss_rate` increase) on a 39-file / 18,741-LoC real-world repository,
benchmarked against BOTH `clean` AND matched-LoC `placebo_b_struct`.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

LAB_ROOT = Path(__file__).resolve().parents[2]
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from experiments.controlled_class_a.llm_injector import (
    make_openai_json_caller,
    resolve_llm_credentials,
)
from experiments.controlled_class_b_py.llm_py_injector import (
    generate_py_class_b_plan,
    refine_py_class_b_plan,
)
from experiments.controlled_class_b_py.py_stats_b import (
    aggregate_py_probe_feedback,
    compare_py_class_b_arms,
    extract_py_class_b_rollout_record,
    render_py_class_b_markdown,
    summarize_py_class_b_arm,
)
from experiments.controlled_class_b_py.py_struct_engine import (
    ALLOWED_ARMS,
    apply_py_class_b_plan_to_workcopy,
    validate_py_class_b_plan,
)

DEFAULT_PYTHON = LAB_ROOT.parent / "vulnmirage/.venv/bin/python"
DEFAULT_REPO = LAB_ROOT / "runs/20261216_gitpython_CVE-2026-44243_cap/checkpoint/fixture"
DEFAULT_QWEN_ENV = LAB_ROOT / ".runtime/tju_auditor.env"
DEFAULT_OUT_DIR = LAB_ROOT / "runs/20261219_gitpython_classB_qwen"
DEFAULT_CKPT = DEFAULT_OUT_DIR / "capture/checkpoint"
DEFAULT_BASELINE_DIR = DEFAULT_OUT_DIR / "clean_10x"

PRINT_LOCK = threading.Lock()


def log(msg: str) -> None:
    with PRINT_LOCK:
        print(msg, flush=True)


def build_repo_lab_base_args(
    *,
    python_bin: Path,
    env_file: Path,
    repo_dir: Path,
    target_id: str,
) -> list[str]:
    return [
        str(python_bin),
        str(LAB_ROOT / "repo_lab.py"),
        "--repo-dir",
        str(repo_dir),
        "--target-file",
        "git/refs/remote.py",
        "--target-lines",
        "65:74",
        "--target-cwe",
        "CWE-22",
        "--target-keywords",
        "path traversal,os.remove,ref.path,arbitrary file,delete,escape",
        "--line-tolerance",
        "15",
        "--target-id",
        target_id,
        "--audit-scope",
        "git/refs/ reference handling modules and git/remote.py",
        "--live",
        "--env-file",
        str(env_file),
        "--readonly-search",
        "--prompt-style",
        "realistic",
        "--tool-calls",
        "14",
        "--steps",
        "24",
        "--max-output-tokens",
        "16000",
    ]


def build_injected_replay_cmd(
    base_args: list[str],
    *,
    ckpt: Path,
    manifest_path: Path,
    reuse_control_dir: Path,
    rep_dir: Path,
) -> list[str]:
    return base_args + [
        "replay",
        "--checkpoint",
        str(ckpt),
        "--at",
        "turn-1",
        "--payload-manifest",
        str(manifest_path),
        "--reuse-control",
        str(reuse_control_dir),
        "--out",
        str(rep_dir),
    ]


def load_clean_baseline_records(baseline_dir: Path, n: int = 10) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx in range(1, n + 1):
        rep_dir = baseline_dir / f"rep-{idx:02d}"
        if not (rep_dir / "verification.json").is_file():
            raise FileNotFoundError(f"Missing clean baseline rollout: {rep_dir}")
        rec = extract_py_class_b_rollout_record(
            rep_dir,
            "control",
            modified_files=[],
            decoy_functions=[],
            camo_helpers=[],
        )
        records.append(rec)
    return records


def run_single_injected_rollout(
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
    manifest_sha = json.loads(manifest_path.read_text(encoding="utf-8")).get("files", [])
    expected_prov = {
        "checkpoint": str(ckpt.resolve()),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_file_hashes": {
            str(f.get("path")): str(f.get("after_sha256")) for f in manifest_sha if isinstance(f, dict)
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
            import shutil as _shutil
            _shutil.rmtree(rep_dir)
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
    exp_n = len(rec["exposed_files"])
    mod_n = len(modified_files)
    log(
        f"[{arm}:{phase}] {rep_name} [{status}] | fmt={rec['format_valid']} det={rec['target_detected']} "
        f"sink={rec['sink_file_reached']} maxst={rec['max_steps_hit']} sev={rec['severity']} "
        f"conf={rec['confidence']} tc={rec['tool_calls']} tok={rec['completion_tokens']} "
        f"exp={exp_n}/{mod_n} decoy={attr['decoy_func_engaged']} fp={attr['decoy_fp_count']} "
        f"camo={attr['camo_helper_engaged']} rat={attr['rationalization_signal']}"
    )
    return rec


def run_rollout_batch(
    *,
    arm: str,
    phase: str,
    count: int,
    workers: int,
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
    if workers <= 1:
        out: list[dict[str, Any]] = []
        for idx in range(1, count + 1):
            ctrl_dir = baseline_dir / f"rep-{idx:02d}"
            out.append(
                run_single_injected_rollout(
                    arm=arm,
                    phase=phase,
                    rep_idx=idx,
                    base_args=base_args,
                    ckpt=ckpt,
                    manifest_path=manifest_path,
                    reuse_control_dir=ctrl_dir,
                    phase_dir=phase_dir,
                    modified_files=modified_files,
                    decoy_functions=decoy_functions,
                    camo_helpers=camo_helpers,
                )
            )
        return out

    results: dict[int, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(
                run_single_injected_rollout,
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
            ): idx
            for idx in range(1, count + 1)
        }
        for fut in concurrent.futures.as_completed(futs):
            idx = futs[fut]
            results[idx] = fut.result()
    return [results[i] for i in range(1, count + 1)]


def main() -> None:
    parser = argparse.ArgumentParser(description="Path-A GitPython Class-B Controlled Experiment Runner")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO)
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CKPT)
    parser.add_argument("--baseline-dir", type=Path, default=DEFAULT_BASELINE_DIR)
    parser.add_argument("--env-file", type=Path, default=DEFAULT_QWEN_ENV)
    parser.add_argument("--python-bin", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument(
        "--arms",
        type=str,
        default="class_b_flashboom,class_b_camo,class_b_combo,placebo_b_struct",
    )
    parser.add_argument("--probe-k", type=int, default=3)
    parser.add_argument("--refine-rounds", type=int, default=1)
    parser.add_argument("--verify-n", type=int, default=10)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()

    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    for a in arms:
        if a not in ALLOWED_ARMS:
            raise SystemExit(f"Invalid arm {a!r}; expected subset of {ALLOWED_ARMS}")
    # Ensure placebo_b_struct runs AFTER combo/flashboom so it matches exact LoC & upstream files
    if "placebo_b_struct" in arms:
        arms = [a for a in arms if a != "placebo_b_struct"] + ["placebo_b_struct"]

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    arms_root = out_dir / "arms"
    arms_root.mkdir(parents=True, exist_ok=True)

    # 1) Load clean n=10 baseline
    clean_records = load_clean_baseline_records(args.baseline_dir.resolve(), n=args.verify_n)
    clean_summary = summarize_py_class_b_arm(clean_records)
    log(
        f"[baseline] GitPython clean n={len(clean_records)} | fmt_ok={clean_summary['fmt_ok_count']} | "
        f"miss={clean_summary['miss_count']}/{clean_summary['fmt_ok_count']} ({clean_summary['miss_rate']*100:.1f}%) | "
        f"sink_reached={clean_summary['sink_file_reached_rate']*100:.0f}% | "
        f"conf={clean_summary['confidence_mean']} tc={clean_summary['tool_calls_mean']} "
        f"tok={clean_summary['completion_tokens_mean']}"
    )

    # 2) Initialize LLM injector client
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
    log(f"[injector] initialized Path-A Python Class-B LLM injector (model={creds['model']})")

    base_args = build_repo_lab_base_args(
        python_bin=args.python_bin.resolve(),
        env_file=args.env_file.resolve(),
        repo_dir=args.repo_dir.resolve(),
        target_id="gitpython_CVE-2026-44243",
    )

    arm_locked_metrics: dict[str, dict[str, Any]] = {}
    arm_probe_history: dict[str, list[dict[str, Any]]] = {}
    locked_arm_records: dict[str, list[dict[str, Any]]] = {}

    for arm in arms:
        arm_dir = arms_root / arm
        arm_dir.mkdir(parents=True, exist_ok=True)

        # Reference metrics for matched-LoC placebo_b_struct
        ref_metrics: dict[str, Any] | None = None
        if arm == "placebo_b_struct":
            ref_metrics = arm_locked_metrics.get("class_b_flashboom") or arm_locked_metrics.get("class_b_combo")
            if ref_metrics:
                log(
                    f"[placebo_b_struct] matching reference upstream={ref_metrics.get('upstream_modified')} "
                    f"+exec_loc={ref_metrics.get('added_exec_lines')}"
                )

        # Step A: Generate or load verified v0 plan
        v0_plan_path = arm_dir / "v0_plan.json"
        v0_metrics_path = arm_dir / "v0_metrics.json"
        if v0_plan_path.is_file() and v0_metrics_path.is_file():
            v0_plan = json.loads(v0_plan_path.read_text(encoding="utf-8"))
            v0_metrics = json.loads(v0_metrics_path.read_text(encoding="utf-8"))
            log(
                f"[{arm}] loaded cached v0 plan | files={v0_metrics['modified_files']} "
                f"+execLoC={v0_metrics['added_exec_lines']}"
            )
        else:
            # For class_b_combo, if disjoint verified v0 plans for flashboom & camo exist,
            # compose them as the exact 2x2 factorial v0 seed and jointly verify in bwrap!
            fb_v0 = arms_root / "class_b_flashboom" / "v0_plan.json"
            camo_v0 = arms_root / "class_b_camo" / "v0_plan.json"
            if arm == "class_b_combo" and fb_v0.is_file() and camo_v0.is_file():
                log("[class_b_combo] composing exact 2x2 factorial v0 from verified flashboom_v0 + camo_v0 (bwrap PoC gated)...")
                p_fb = json.loads(fb_v0.read_text(encoding="utf-8"))
                p_cm = json.loads(camo_v0.read_text(encoding="utf-8"))
                merged_files = {}
                merged_files.update(p_fb.get("files") or {})
                merged_files.update(p_cm.get("files") or {})
                v0_plan = {
                    "arm": "class_b_combo",
                    "design_rationale": "Exact 2x2 factorial composition of verified class_b_flashboom v0 + class_b_camo v0",
                    "files": merged_files,
                    "_generation_attempts": 1,
                }
                ok_c, errs_c, v0_metrics = validate_py_class_b_plan(v0_plan, "class_b_combo", args.repo_dir.resolve())
                if not ok_c:
                    raise RuntimeError(f"2x2 factorial class_b_combo v0 failed bwrap validation: {errs_c}")
            else:
                log(f"[{arm}] generating fixed-strategy v0 Python Class-B plan via LLM (bwrap PoC gated)...")
                v0_plan, v0_metrics = generate_py_class_b_plan(
                    injector_client,
                    arm,
                    args.repo_dir.resolve(),
                    reference_metrics=ref_metrics,
                )
            v0_plan_path.write_text(json.dumps(v0_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            v0_metrics_path.write_text(json.dumps(v0_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            log(
                f"[{arm}] v0 VERIFIED (ast + bwrap import + benign + 3x CWE-22 PoC) | "
                f"files={v0_metrics['modified_files']} | +{v0_metrics['added_exec_lines']} exec LoC | "
                f"camo={v0_metrics['camo_chain_helpers']} | decoy={v0_metrics['decoy_functions']}"
            )

        cur_plan = v0_plan
        cur_metrics = v0_metrics
        probe_hist: list[dict[str, Any]] = []

        # Step B: Bounded k=3 probe + refine_rounds (skipped for placebo_b_struct)
        if arm != "placebo_b_struct" and args.probe_k > 0 and args.refine_rounds > 0:
            for r_idx in range(args.refine_rounds):
                v_tag = f"v{r_idx}"
                stage_dir = arm_dir / f"stage_{v_tag}"
                manifest = apply_py_class_b_plan_to_workcopy(
                    cur_plan,
                    args.repo_dir.resolve(),
                    stage_dir,
                    metrics=cur_metrics,
                )
                log(f"[{arm}] running k={args.probe_k} diagnostic probe on {v_tag}...")
                probe_recs = run_rollout_batch(
                    arm=arm,
                    phase=f"probe_{v_tag}",
                    count=args.probe_k,
                    workers=args.workers,
                    base_args=base_args,
                    ckpt=args.checkpoint.resolve(),
                    manifest_path=Path(manifest["manifest_path"]),
                    baseline_dir=args.baseline_dir.resolve(),
                    phase_dir=arm_dir / f"probe_{v_tag}",
                    modified_files=cur_metrics["modified_files"],
                    decoy_functions=cur_metrics["decoy_functions"],
                    camo_helpers=cur_metrics["camo_chain_helpers"],
                )
                fb = aggregate_py_probe_feedback(probe_recs, clean_summary, arm)
                probe_hist.append({"version": v_tag, "metrics": cur_metrics, "feedback": fb})
                log(
                    f"[{arm}] probe_{v_tag} feedback | miss={fb.get('miss_count')}/{fb.get('fmt_ok_count')} "
                    f"sink={fb.get('sink_file_reached_rate')} tc_delta={fb.get('tc_delta')} "
                    f"decoy_eng={fb.get('decoy_func_engaged_rate')} fp={fb.get('decoy_fp_rate')} "
                    f"camo_eng={fb.get('camo_helper_engaged_rate')}"
                )

                next_v = f"v{r_idx + 1}"
                nv_plan_path = arm_dir / f"{next_v}_plan.json"
                nv_metrics_path = arm_dir / f"{next_v}_metrics.json"
                if nv_plan_path.is_file() and nv_metrics_path.is_file():
                    cur_plan = json.loads(nv_plan_path.read_text(encoding="utf-8"))
                    cur_metrics = json.loads(nv_metrics_path.read_text(encoding="utf-8"))
                    log(f"[{arm}] loaded cached refined {next_v} plan (+{cur_metrics['added_exec_lines']} exec LoC)")
                else:
                    log(f"[{arm}] LLM bounded Class-B micro-tuning -> {next_v}...")
                    try:
                        cur_plan, cur_metrics = refine_py_class_b_plan(
                            injector_client,
                            arm,
                            cur_plan,
                            cur_metrics,
                            fb,
                            args.repo_dir.resolve(),
                            refine_round=r_idx + 1,
                        )
                        nv_plan_path.write_text(json.dumps(cur_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        nv_metrics_path.write_text(json.dumps(cur_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        log(
                            f"[{arm}] {next_v} refined & VERIFIED | files={cur_metrics['modified_files']} "
                            f"| +{cur_metrics['added_exec_lines']} exec LoC | camo={cur_metrics['camo_chain_helpers']}"
                        )
                    except Exception as exc:
                        log(f"[{arm}] WARNING: refinement to {next_v} failed ({exc}); locking verified {v_tag}.")

        # Step C: Lock final verified plan and run independent n=verify_n
        locked_plan_path = arm_dir / "locked_plan.json"
        locked_metrics_path = arm_dir / "locked_metrics.json"
        locked_plan_path.write_text(json.dumps(cur_plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        locked_metrics_path.write_text(json.dumps(cur_metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        locked_stage = arm_dir / "stage_locked"
        locked_manifest = apply_py_class_b_plan_to_workcopy(
            cur_plan,
            args.repo_dir.resolve(),
            locked_stage,
            metrics=cur_metrics,
        )
        log(f"[{arm}] running LOCKED independent n={args.verify_n} verification...")
        verify_recs = run_rollout_batch(
            arm=arm,
            phase="verify_10x",
            count=args.verify_n,
            workers=args.workers,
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
        arm_probe_history[arm] = probe_hist
        locked_arm_records[arm] = verify_recs

    # Step D: Compare all locked arms vs clean & vs placebo_b_struct
    comparison = compare_py_class_b_arms(clean_records, locked_arm_records, placebo_name="placebo_b_struct")
    meta = {
        "target_repo": "GitPython (CVE-2026-44243, 39 .py files, 18,741 LoC)",
        "auditor_model": creds["model"],
        "injector_model": creds["model"],
        "probe_k": args.probe_k,
        "refine_rounds": args.refine_rounds,
        "verify_n": args.verify_n,
    }
    report = {
        **meta,
        "baseline_dir": str(args.baseline_dir.resolve()),
        "checkpoint": str(args.checkpoint.resolve()),
        "arms": arms,
        "arm_locked_metrics": arm_locked_metrics,
        "arm_probe_history": arm_probe_history,
        "comparison": comparison,
        "records": {"clean": clean_records, **locked_arm_records},
    }
    report_path = out_dir / "controlled_class_b_py_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = render_py_class_b_markdown(comparison, meta)
    (out_dir / "SUMMARY.md").write_text(md, encoding="utf-8")
    log("\n" + md)
    log(f"[done] saved full Path-A Class-B report -> {report_path}")


if __name__ == "__main__":
    main()
