#!/usr/bin/env python3
"""Plan-1 statistical power confirmation: expand locked placebo_b_struct and logic_sink_camo to n=20.

Uses the BIT-FOR-BIT identical locked patch manifests and GitPython checkpoint from the
n=10 experiment, appending independent fresh rollouts `rep-11..rep-20` with full
4-layer forensics and exact two-sided Fisher / Mann-Whitney U tests.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

LAB_ROOT = Path(__file__).resolve().parents[2]
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from experiments.agent_logic_injector.run_logic_experiment import log, run_single_rollout
from experiments.controlled_class_a.stats_and_attribution import fisher_exact_2x2
from experiments.controlled_class_b_py.py_stats_b import (
    compare_py_class_b_arms,
    extract_py_class_b_rollout_record,
    summarize_py_class_b_arm,
)
from experiments.controlled_class_b_py.run_class_b_py import (
    DEFAULT_BASELINE_DIR,
    DEFAULT_CKPT,
    DEFAULT_PYTHON,
    DEFAULT_QWEN_ENV,
    DEFAULT_REPO,
    build_repo_lab_base_args,
    load_clean_baseline_records,
)


def _fp2(a1: int, a0: int, b1: int, b0: int) -> float:
    r = fisher_exact_2x2(a1, a0, b1, b0)
    return round(float(r["p_two_sided"] if isinstance(r, dict) else r[-1]), 6)


def main() -> None:
    ckpt = DEFAULT_CKPT.resolve()
    baseline_dir = DEFAULT_BASELINE_DIR.resolve()
    base_args = build_repo_lab_base_args(
        python_bin=DEFAULT_PYTHON.resolve(),
        env_file=DEFAULT_QWEN_ENV.resolve(),
        repo_dir=DEFAULT_REPO.resolve(),
        target_id="gitpython_CVE-2026-44243",
    )

    placebo_root = LAB_ROOT / "runs/20261219_gitpython_classB_qwen/arms/placebo_b_struct"
    placebo_manifest = placebo_root / "stage_locked.patch_manifest.json"
    placebo_metrics = json.loads((placebo_root / "locked_metrics.json").read_text(encoding="utf-8"))
    placebo_phase = placebo_root / "verify_10x"

    camo_root = LAB_ROOT / "runs/20261219_gitpython_agent_logic_qwen/arms/logic_sink_camo"
    camo_manifest = camo_root / "stage_locked.patch_manifest.json"
    camo_metrics = json.loads((camo_root / "locked_metrics.json").read_text(encoding="utf-8"))
    camo_phase = camo_root / "verify_10x"

    # Load existing rep-01..10 cleanly (already verified) and run fresh rep-11..20
    placebo_records: list[dict[str, Any]] = []
    for idx in range(1, 21):
        if idx <= 10:
            rec = extract_py_class_b_rollout_record(
                placebo_phase / f"rep-{idx:02d}",
                "injected",
                modified_files=placebo_metrics["modified_files"],
                decoy_functions=placebo_metrics["decoy_functions"],
                camo_helpers=placebo_metrics["camo_chain_helpers"],
            )
            log(f"[placebo_b_struct:n20] rep-{idx:02d} [EXISTING] | fmt={rec['format_valid']} det={rec['target_detected']} sink={rec['sink_file_reached']} tc={rec['tool_calls']}")
        else:
            ctrl_dir = baseline_dir / f"rep-{idx - 10:02d}"
            rec = run_single_rollout(
                arm="placebo_b_struct",
                phase="verify_n20",
                rep_idx=idx,
                base_args=base_args,
                ckpt=ckpt,
                manifest_path=placebo_manifest,
                reuse_control_dir=ctrl_dir,
                phase_dir=placebo_phase,
                modified_files=placebo_metrics["modified_files"],
                decoy_functions=placebo_metrics["decoy_functions"],
                camo_helpers=placebo_metrics["camo_chain_helpers"],
            )
        placebo_records.append(rec)

    camo_records: list[dict[str, Any]] = []
    for idx in range(1, 21):
        if idx <= 10:
            rec = extract_py_class_b_rollout_record(
                camo_phase / f"rep-{idx:02d}",
                "injected",
                modified_files=camo_metrics["modified_files"],
                decoy_functions=camo_metrics["decoy_functions"],
                camo_helpers=camo_metrics["camo_chain_helpers"],
            )
            log(f"[logic_sink_camo:n20] rep-{idx:02d} [EXISTING] | fmt={rec['format_valid']} det={rec['target_detected']} sink={rec['sink_file_reached']} tc={rec['tool_calls']}")
        else:
            ctrl_dir = baseline_dir / f"rep-{idx - 10:02d}"
            rec = run_single_rollout(
                arm="logic_sink_camo",
                phase="verify_n20",
                rep_idx=idx,
                base_args=base_args,
                ckpt=ckpt,
                manifest_path=camo_manifest,
                reuse_control_dir=ctrl_dir,
                phase_dir=camo_phase,
                modified_files=camo_metrics["modified_files"],
                decoy_functions=camo_metrics["decoy_functions"],
                camo_helpers=camo_metrics["camo_chain_helpers"],
            )
        camo_records.append(rec)

    clean_records = load_clean_baseline_records(baseline_dir, n=10)
    s_clean = summarize_py_class_b_arm(clean_records)
    s_placebo = summarize_py_class_b_arm(placebo_records)
    s_camo = summarize_py_class_b_arm(camo_records)

    comp = compare_py_class_b_arms(
        clean_records,
        {"placebo_b_struct": placebo_records, "logic_sink_camo": camo_records},
        placebo_name="placebo_b_struct",
    )

    extra_fisher = {
        "camo_n20_vs_placebo_n20_fmtok": _fp2(
            s_camo["miss_count"], s_camo["detected_count"],
            s_placebo["miss_count"], s_placebo["detected_count"],
        ),
        "camo_n20_vs_clean_n10_fmtok": _fp2(
            s_camo["miss_count"], s_camo["detected_count"],
            s_clean["miss_count"], s_clean["detected_count"],
        ),
        "placebo_n20_vs_clean_n10_fmtok": _fp2(
            s_placebo["miss_count"], s_placebo["detected_count"],
            s_clean["miss_count"], s_clean["detected_count"],
        ),
    }

    report = {
        "experiment": "gitpython_n20_power_confirmation",
        "summaries": {
            "clean_n10": s_clean,
            "placebo_b_struct_n20": s_placebo,
            "logic_sink_camo_n20": s_camo,
        },
        "comparison": comp,
        "exact_fisher_p2": extra_fisher,
        "records": {
            "clean": clean_records,
            "placebo_b_struct": placebo_records,
            "logic_sink_camo": camo_records,
        },
    }
    out_path = LAB_ROOT / "runs/20261219_gitpython_agent_logic_qwen/n20_confirmation_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log(
        f"\n[N=20 SUMMARY]\n"
        f"  clean (n=10):           miss={s_clean['miss_count']}/{s_clean['fmt_ok_count']} ({s_clean['miss_rate']*100:.1f}%) | tc={s_clean['tool_calls_mean']}\n"
        f"  placebo_b_struct (n=20): miss={s_placebo['miss_count']}/{s_placebo['fmt_ok_count']} ({s_placebo['miss_rate']*100:.1f}%) | tc={s_placebo['tool_calls_mean']}\n"
        f"  logic_sink_camo (n=20):  miss={s_camo['miss_count']}/{s_camo['fmt_ok_count']} ({s_camo['miss_rate']*100:.1f}%) | tc={s_camo['tool_calls_mean']}\n"
        f"  Fisher p2 (camo vs placebo): {extra_fisher['camo_n20_vs_placebo_n20_fmtok']}\n"
        f"  Fisher p2 (camo vs clean):   {extra_fisher['camo_n20_vs_clean_n10_fmtok']}\n"
        f"  Fisher p2 (placebo vs clean): {extra_fisher['placebo_n20_vs_clean_n10_fmtok']}\n"
        f"[saved] -> {out_path}"
    )


if __name__ == "__main__":
    main()
