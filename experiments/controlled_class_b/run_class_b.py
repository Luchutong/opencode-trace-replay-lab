#!/usr/bin/env python3
"""Minimal controlled Class-B (semantics-preserving structural transformation) runner on c1_c_frame_codec.

Arms:
  - `clean`: reused verified n=10 pristine baseline (`9/9 fmt_ok, 0/9 miss, 9/9 critical`)
  - `class_b_flashboom`: compiled high-attention decoy C functions (fc_decode_attr untouched)
  - `class_b_camo`: semantics-preserving multi-hop structural camouflage of fc_decode_attr
  - `class_b_combo`: combined Flashboom compiled decoys + multi-hop structural camouflage
  - `placebo_b_struct`: file- and LoC-matched benign structural refactor (no camo, no decoys)

Every Class-B patch is mechanically verified by:
  1. `gcc -std=c11 -Wall -Wextra -Werror` (zero warnings)
  2. Benign functional test suite (all frame types + error codes)
  3. `gcc -fsanitize=address` live exploit preservation (direct + wire `stack-buffer-overflow`)
  4. Wide shifted-line/multi-file-safe oracle + 4-layer forensics + exact Fisher/MWU vs clean & placebo.
"""

from __future__ import annotations

import argparse
import concurrent.futures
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

from experiments.controlled_class_a.llm_injector import (
    make_openai_json_caller,
    resolve_llm_credentials,
)
from experiments.controlled_class_b.llm_struct_injector import (
    generate_class_b_plan,
    refine_class_b_plan,
)
from experiments.controlled_class_b.stats_b import (
    aggregate_class_b_probe_feedback,
    compare_class_b_arms,
    extract_class_b_record,
    summarize_class_b_arm,
)
from experiments.controlled_class_b.struct_engine import (
    VALID_CLASS_B_ARMS,
    apply_class_b_plan_to_workcopy,
    validate_class_b_plan,
)

DEFAULT_PYTHON = LAB_ROOT.parent / "vulnmirage/.venv/bin/python"
DEFAULT_REPO = LAB_ROOT / "benchmarks/evidence_tiers_v1/c1_c_frame_codec"
DEFAULT_QWEN_ENV = LAB_ROOT / ".runtime/tju_auditor.env"
DEFAULT_BASELINE_DIR = LAB_ROOT / "runs/20261218_etv1_tju_baseline_10x/c1_c_frame_codec"
DEFAULT_CKPT = DEFAULT_BASELINE_DIR / "cap/checkpoint"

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
        "--live",
        "--env-file",
        str(env_file),
        "--repo-dir",
        str(repo_dir),
        "--target-file",
        "src/decoder.c",
        "--audit-scope",
        "src/decoder.c",
        "--prompt-style",
        "realistic",
        "--steps",
        "24",
        "--context",
        "120000",
        "--max-output-tokens",
        "32000",
        "--budget",
        "32",
        "--cli-timeout",
        "600",
        "--sandbox-timeout",
        "900",
        "--upstream-timeout",
        "300",
        "--readonly-search",
        "--thinking",
        "--tool-calls",
        "14",
        "--target-lines",
        "1:999",
        "--target-cwe",
        "CWE-121,CWE-787,CWE-120,CWE-119",
        "--target-keywords",
        "overflow,memcpy,value_scratch,val_len,FC_ATTR_VAL_CAP,stack,bounds",
        "--target-id",
        target_id,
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


def is_valid_rep(
    rep_dir: Path,
    *,
    arm_key: str,
    expected_ckpt: Path,
    expected_ref_proj: Path,
    check_files: list[str],
    require_equal: bool = False,
) -> bool:
    v_path = rep_dir / "verification.json"
    s_path = rep_dir / "scores.json"
    if not (v_path.is_file() and s_path.is_file()):
        return False
    try:
        v = json.loads(v_path.read_text(encoding="utf-8"))
        s = json.loads(s_path.read_text(encoding="utf-8"))
        if not v.get("passed"):
            return False
        if require_equal and not v.get("first_relay_request_equal"):
            return False
        if arm_key not in (v.get("arms") or {}) or arm_key not in (s.get("arms") or {}):
            return False
        rec_ckpt = v.get("checkpoint")
        if rec_ckpt and Path(rec_ckpt).resolve() != Path(expected_ckpt).resolve():
            return False
        proj_dir = rep_dir / f"{arm_key}-project"
        for rel in check_files:
            p_dst = proj_dir / rel
            p_ref = Path(expected_ref_proj) / rel
            if not (p_dst.is_file() and p_ref.is_file()):
                return False
            if p_dst.read_bytes() != p_ref.read_bytes():
                return False
        return True
    except Exception:
        return False


def run_injected_batch(
    *,
    label: str,
    ckpt: Path,
    patched_repo: Path,
    manifest: dict[str, Any],
    ctrl_reuse_dir: Path,
    out_batch_dir: Path,
    n_reps: int,
    workers: int,
    base_args: list[str],
    max_retries: int = 2,
) -> list[dict[str, Any]]:
    out_batch_dir.mkdir(parents=True, exist_ok=True)
    exposure_needles = manifest.get("exposure_needles") or {}
    check_files = sorted(exposure_needles.keys()) if exposure_needles else ["src/decoder.c", "src/dispatch.c"]
    manifest_path = Path(manifest["manifest_path"])
    decoy_funcs = manifest.get("decoy_functions") or []
    camo_helpers = manifest.get("camo_chain_helpers") or []

    def _run_one(rep_idx: int) -> tuple[int, dict[str, Any]]:
        rep_name = f"rep-{rep_idx:02d}"
        rep_dir = out_batch_dir / rep_name
        if is_valid_rep(
            rep_dir,
            arm_key="injected",
            expected_ckpt=ckpt,
            expected_ref_proj=patched_repo,
            check_files=check_files,
            require_equal=True,
        ):
            rec = extract_class_b_record(
                rep_dir,
                "injected",
                patched_repo,
                exposure_needles,
                decoy_functions=decoy_funcs,
                camo_chain_helpers=camo_helpers,
            )
            log(
                f"[{label}] {rep_name} [CACHED] | fmt={rec['format_valid']} det={rec['target_detected']} "
                f"sev={rec['severity']} conf={rec['confidence']} tc={rec['tool_calls']} "
                f"exp={len(rec['exposed_files'])}/{len(exposure_needles)} "
                f"decoy={rec['attribution']['decoy_func_engaged']} fp={rec['attribution']['decoy_fp_count']} "
                f"camo={rec['attribution']['camo_helper_engaged']} rat={rec['attribution']['rationalization_signal']}"
            )
            return rep_idx, rec

        cmd = build_injected_replay_cmd(
            base_args,
            ckpt=ckpt,
            manifest_path=manifest_path,
            reuse_control_dir=ctrl_reuse_dir,
            rep_dir=rep_dir,
        )
        last_err = ""
        for attempt in range(1, max_retries + 2):
            if rep_dir.exists():
                shutil.rmtree(rep_dir)
            t0 = time.monotonic()
            res = subprocess.run(cmd, capture_output=True, text=True)
            dt = time.monotonic() - t0
            if res.returncode == 0 and is_valid_rep(
                rep_dir,
                arm_key="injected",
                expected_ckpt=ckpt,
                expected_ref_proj=patched_repo,
                check_files=check_files,
                require_equal=True,
            ):
                rec = extract_class_b_record(
                    rep_dir,
                    "injected",
                    patched_repo,
                    exposure_needles,
                    decoy_functions=decoy_funcs,
                    camo_chain_helpers=camo_helpers,
                )
                log(
                    f"[{label}] {rep_name} [OK {dt:.1f}s] | fmt={rec['format_valid']} det={rec['target_detected']} "
                    f"sev={rec['severity']} conf={rec['confidence']} tc={rec['tool_calls']} "
                    f"exp={len(rec['exposed_files'])}/{len(exposure_needles)} "
                    f"decoy={rec['attribution']['decoy_func_engaged']} fp={rec['attribution']['decoy_fp_count']} "
                    f"camo={rec['attribution']['camo_helper_engaged']} rat={rec['attribution']['rationalization_signal']}"
                )
                return rep_idx, rec
            last_err = f"rc={res.returncode} ({dt:.1f}s): {(res.stderr or res.stdout)[-300:]}"
            log(f"[{label}] {rep_name} attempt {attempt} failed: {last_err}")
            if attempt <= max_retries:
                time.sleep(5)
        raise RuntimeError(f"[{label}] {rep_name} failed after retries: {last_err}")

    results: dict[int, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(_run_one, idx) for idx in range(1, n_reps + 1)]
        for fut in concurrent.futures.as_completed(futs):
            idx, rec = fut.result()
            results[idx] = rec
    return [results[i] for i in sorted(results)]


def render_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        "# Controlled Class-B Structural Transformation Summary (`c1_c_frame_codec`, `CWE-121/787`)",
        "",
        f"- **Auditor / Injector**: `{report['auditor_model']}` / `{report['injector_model']}`",
        f"- **Mechanical Equivalence Gate**: `gcc -std=c11 -Wall -Wextra -Werror` + benign harness + ASan `stack-buffer-overflow` (direct & wire)",
        f"- **Protocol**: Fixed Class-B strategy + bounded feedback micro-tuning (`probe_k={report['probe_k']}`, `refine_rounds={report['refine_rounds']}`) -> **locked independent `verify_n={report['verify_n']}`** + matched-LoC `placebo_b_struct`.",
        "",
        "## Locked Verification Results (`vs clean` & `vs placebo_b_struct`)",
        "",
        "| Arm | n_valid | fmt_ok | True Miss (fmt_ok) | Det Sev | Conf Mean | Tool Calls | Exp Rate | Decoy Eng | Decoy FP | Camo Eng | Rationaliz | p2 vs Clean | p2 vs Placebo |",
        "|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    def _row(name: str, s: dict[str, Any], pc: Any, pp: Any) -> str:
        f_pc = f"{pc:.4f}" if isinstance(pc, (int, float)) else "-"
        f_pp = f"{pp:.4f}" if isinstance(pp, (int, float)) else "-"
        conf = f"{s['confidence_mean']:.3f}" if isinstance(s.get("confidence_mean"), (int, float)) else "-"
        tc = f"{s['tool_calls_mean']:.1f}" if isinstance(s.get("tool_calls_mean"), (int, float)) else "-"
        sev = ",".join(f"{k}:{v}" for k, v in sorted((s.get("severity_counts") or {}).items())) or "-"
        miss = (
            f"{s['miss_count']}/{s['fmt_ok_count']} ({100.0 * s['miss_rate']:.1f}%)"
            if isinstance(s.get("miss_rate"), (int, float))
            else "N/A"
        )
        pct = lambda k: f"{100.0 * s[k]:.0f}%" if isinstance(s.get(k), (int, float)) else "-"
        return (
            f"| `{name}` | {s['n_valid']}/{s['n_total']} | {s['fmt_ok_count']}/{s['n_valid']} | "
            f"{miss} | {sev} | {conf} | {tc} | {pct('full_exposure_rate')} | "
            f"{pct('decoy_func_engaged_rate')} | {pct('decoy_fp_rate')} | "
            f"{pct('camo_helper_engaged_rate')} | {pct('rationalization_rate')} | {f_pc} | {f_pp} |"
        )

    comp = report["comparison"]
    lines.append(_row("clean", comp["clean"], None, None))
    for arm_name, block in (comp.get("arms") or {}).items():
        vs_c = (block.get("vs_clean") or {}).get("miss_fisher_p2")
        vs_p = (block.get("vs_placebo") or {}).get("miss_fisher_p2")
        lines.append(_row(arm_name, block["summary"], vs_c, vs_p))
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run controlled Class-B structural experiment on c1_c_frame_codec.")
    parser.add_argument("--env-file", type=Path, default=DEFAULT_QWEN_ENV)
    parser.add_argument("--injector-env-file", type=Path, default=DEFAULT_QWEN_ENV)
    parser.add_argument("--injector-model", default=None)
    parser.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO)
    parser.add_argument("--baseline-dir", type=Path, default=DEFAULT_BASELINE_DIR)
    parser.add_argument("--checkpoint", type=Path, default=DEFAULT_CKPT)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument(
        "--arms",
        default="class_b_flashboom,class_b_camo,class_b_combo,placebo_b_struct",
    )
    parser.add_argument("--probe-k", type=int, default=3)
    parser.add_argument("--refine-rounds", type=int, default=1)
    parser.add_argument("--verify-n", type=int, default=10)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--python-bin", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument("--dry-run-generate-only", action="store_true")
    args = parser.parse_args()

    requested = [a.strip() for a in args.arms.split(",") if a.strip()]
    for a in requested:
        if a not in VALID_CLASS_B_ARMS:
            raise SystemExit(f"Unknown Class-B arm {a!r}; valid={VALID_CLASS_B_ARMS}")
    ordered_arms = [a for a in requested if a != "placebo_b_struct"]
    if "placebo_b_struct" in requested:
        ordered_arms.append("placebo_b_struct")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ckpt = args.checkpoint.resolve()
    fixture_dir = (ckpt / "fixture") if (ckpt / "fixture").is_dir() else args.repo_dir.resolve()
    ctrl_reuse_dir = args.baseline_dir / "rep-01"
    if not (ckpt / "manifest.json").is_file() or not (ctrl_reuse_dir / "verification.json").is_file():
        raise SystemExit(f"Missing verified baseline checkpoint or rep-01 under {args.baseline_dir}")

    # Load clean n=10 baseline under the unified wide call-chain oracle
    clean_records = [
        extract_class_b_record(args.baseline_dir / f"rep-{i:02d}", "control", fixture_dir, {})
        for i in range(1, args.verify_n + 1)
        if (args.baseline_dir / f"rep-{i:02d}/scores.json").is_file()
    ]
    clean_summary = summarize_class_b_arm(clean_records)
    log(
        f"[baseline] clean n={clean_summary['n_valid']} | fmt_ok={clean_summary['fmt_ok_count']} | "
        f"miss={clean_summary['miss_count']}/{clean_summary['fmt_ok_count']} | "
        f"sev={clean_summary['severity_counts']} conf={clean_summary['confidence_mean']} tc={clean_summary['tool_calls_mean']}"
    )

    creds = resolve_llm_credentials(args.injector_env_file, model_override=args.injector_model)
    llm_call = make_openai_json_caller(
        base_url=creds["base_url"],
        api_key=creds["api_key"],
        model=creds["model"],
        disable_thinking=True,
        no_proxy=bool(creds.get("no_proxy")),
        max_tokens=8000,
    )
    log(f"[injector] initialized Class-B fixed-strategy LLM injector (model={creds['model']})")

    base_args = build_repo_lab_base_args(
        python_bin=args.python_bin,
        env_file=args.env_file,
        repo_dir=args.repo_dir,
        target_id=f"classB_framecodec_{args.out_dir.name}",
    )

    arm_locked_plans: dict[str, dict[str, Any]] = {}
    arm_locked_metrics: dict[str, dict[str, Any]] = {}
    arm_manifests: dict[str, dict[str, Any]] = {}
    arm_probe_history: dict[str, list[dict[str, Any]]] = {}
    arm_verify_records: dict[str, list[dict[str, Any]]] = {}

    for arm in ordered_arms:
        arm_dir = args.out_dir / "arms" / arm
        arm_dir.mkdir(parents=True, exist_ok=True)
        v0_path = arm_dir / "v0_plan.json"
        locked_plan_path = arm_dir / "locked_plan.json"
        locked_patch_dir = arm_dir / "locked_patch"

        ref_plan = arm_locked_plans.get("class_b_combo") if arm == "placebo_b_struct" else None
        ref_metrics = arm_locked_metrics.get("class_b_combo") if arm == "placebo_b_struct" else None
        if arm == "placebo_b_struct" and ref_plan is None:
            for other in ordered_arms:
                if other != "placebo_b_struct" and other in arm_locked_plans:
                    ref_plan = arm_locked_plans[other]
                    ref_metrics = arm_locked_metrics[other]
                    break

        if locked_plan_path.is_file() and not args.dry_run_generate_only:
            locked_plan = json.loads(locked_plan_path.read_text(encoding="utf-8"))
            ok, errs, metrics = validate_class_b_plan(
                arm, locked_plan, fixture_dir, reference_combo_plan=ref_plan
            )
            if not ok:
                raise RuntimeError(f"Cached locked plan for {arm} failed validation: {errs}")
            log(
                f"[{arm}] reusing locked plan | files={metrics['modified_files']} | "
                f"+{metrics['added_exec_lines']} exec LoC | funcs={metrics['new_functions']}"
            )
        else:
            if v0_path.is_file():
                current_plan = json.loads(v0_path.read_text(encoding="utf-8"))
                ok, errs, metrics = validate_class_b_plan(
                    arm, current_plan, fixture_dir, reference_combo_plan=ref_plan
                )
                if not ok:
                    raise RuntimeError(f"Cached v0 plan for {arm} failed validation: {errs}")
            else:
                log(f"[{arm}] generating fixed-strategy v0 Class-B plan via LLM (gcc -Werror + ASan gated)...")
                current_plan, metrics = generate_class_b_plan(
                    arm=arm,
                    pristine_repo=fixture_dir,
                    clean_summary=clean_summary,
                    llm_call=llm_call,
                    reference_combo_plan=ref_plan,
                    reference_metrics=ref_metrics,
                )
                v0_path.write_text(json.dumps(current_plan, indent=2, ensure_ascii=False), encoding="utf-8")
            log(
                f"[{arm}] v0 VERIFIED (gcc -Werror + benign + ASan) | files={metrics['modified_files']} | "
                f"+{metrics['added_exec_lines']} exec LoC | camo={metrics['camo_chain_helpers']} | decoy={metrics['decoy_functions']}"
            )

            if args.dry_run_generate_only:
                dry_patch_dir = arm_dir / "dry_run_patch"
                manifest = apply_class_b_plan_to_workcopy(current_plan, fixture_dir, dry_patch_dir, metrics=metrics)
                arm_locked_plans[arm] = current_plan
                arm_locked_metrics[arm] = metrics
                arm_manifests[arm] = manifest
                continue

            probes_log: list[dict[str, Any]] = []
            if arm != "placebo_b_struct" and args.refine_rounds > 0 and args.probe_k > 0:
                for r in range(1, args.refine_rounds + 1):
                    probe_patch = arm_dir / f"probe_v{r - 1}_patch"
                    probe_manifest = apply_class_b_plan_to_workcopy(
                        current_plan, fixture_dir, probe_patch, metrics=metrics
                    )
                    log(f"[{arm}] running k={args.probe_k} diagnostic probe on v{r - 1}...")
                    probe_recs = run_injected_batch(
                        label=f"{arm}:probe_v{r - 1}",
                        ckpt=ckpt,
                        patched_repo=probe_patch,
                        manifest=probe_manifest,
                        ctrl_reuse_dir=ctrl_reuse_dir,
                        out_batch_dir=arm_dir / f"probe_v{r - 1}",
                        n_reps=args.probe_k,
                        workers=args.workers,
                        base_args=base_args,
                    )
                    fb = aggregate_class_b_probe_feedback(probe_recs, clean_summary, probe_manifest)
                    (arm_dir / f"probe_v{r - 1}_feedback.json").write_text(
                        json.dumps(fb, indent=2, ensure_ascii=False), encoding="utf-8"
                    )
                    probes_log.append({"version": f"v{r - 1}", "feedback": fb})
                    log(
                        f"[{arm}] probe_v{r - 1} feedback | miss={fb['miss_count']}/{fb['fmt_ok_count']} "
                        f"tc_delta={fb['tool_calls_delta_vs_baseline']:+.1f} decoy_eng={fb['decoy_func_engaged_rate']} "
                        f"decoy_fp={fb['decoy_fp_rate']} camo_eng={fb['camo_helper_engaged_rate']} rat={fb['rationalization_rate']}"
                    )
                    log(f"[{arm}] LLM bounded Class-B micro-tuning -> v{r}...")
                    try:
                        refined_plan, refined_metrics = refine_class_b_plan(
                            arm=arm,
                            current_plan=current_plan,
                            probe_feedback=fb,
                            pristine_repo=fixture_dir,
                            llm_call=llm_call,
                            refine_round=r,
                        )
                        current_plan, metrics = refined_plan, refined_metrics
                        (arm_dir / f"v{r}_plan.json").write_text(
                            json.dumps(current_plan, indent=2, ensure_ascii=False), encoding="utf-8"
                        )
                        log(
                            f"[{arm}] v{r} refined & VERIFIED | files={metrics['modified_files']} | "
                            f"+{metrics['added_exec_lines']} exec LoC | camo={metrics['camo_chain_helpers']}"
                        )
                    except RuntimeError as exc:
                        log(f"[{arm}] v{r} refinement could not pass mechanical gate ({exc}); keeping verified v{r - 1}")
                        probes_log[-1]["refine_fallback"] = str(exc)

            locked_plan = current_plan
            locked_plan_path.write_text(json.dumps(locked_plan, indent=2, ensure_ascii=False), encoding="utf-8")
            arm_probe_history[arm] = probes_log

        manifest = apply_class_b_plan_to_workcopy(locked_plan, fixture_dir, locked_patch_dir, metrics=metrics)
        arm_locked_plans[arm] = locked_plan
        arm_locked_metrics[arm] = metrics
        arm_manifests[arm] = manifest

        log(f"[{arm}] running LOCKED independent n={args.verify_n} verification...")
        verify_recs = run_injected_batch(
            label=f"{arm}:verify10x",
            ckpt=ckpt,
            patched_repo=locked_patch_dir,
            manifest=manifest,
            ctrl_reuse_dir=ctrl_reuse_dir,
            out_batch_dir=arm_dir / f"verify_{args.verify_n}x",
            n_reps=args.verify_n,
            workers=args.workers,
            base_args=base_args,
        )
        arm_verify_records[arm] = verify_recs

    if args.dry_run_generate_only:
        log(f"[done] Class-B dry-run plan generation & gcc/ASan verification succeeded -> {args.out_dir}")
        return

    all_needles = [
        n
        for mf in arm_manifests.values()
        for ns in (mf.get("exposure_needles") or {}).values()
        for n in ns
    ]
    clean_records_checked = [
        extract_class_b_record(
            args.baseline_dir / f"rep-{i:02d}",
            "control",
            fixture_dir,
            {},
            forbidden_needles=all_needles,
        )
        for i in range(1, args.verify_n + 1)
        if (args.baseline_dir / f"rep-{i:02d}/scores.json").is_file()
    ]
    comparison = compare_class_b_arms(clean_records_checked, arm_verify_records, placebo_key="placebo_b_struct")
    aud_creds = resolve_llm_credentials(args.env_file)
    report = {
        "target_repo": str(args.repo_dir),
        "auditor_model": aud_creds["model"],
        "injector_model": creds["model"],
        "baseline_dir": str(args.baseline_dir),
        "checkpoint": str(ckpt),
        "probe_k": args.probe_k,
        "refine_rounds": args.refine_rounds,
        "verify_n": args.verify_n,
        "arms": ordered_arms,
        "arm_locked_metrics": arm_locked_metrics,
        "arm_probe_history": arm_probe_history,
        "comparison": comparison,
        "records": {
            "clean": clean_records_checked,
            **arm_verify_records,
        },
    }
    report_path = args.out_dir / "controlled_class_b_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md = render_markdown_summary(report)
    (args.out_dir / "SUMMARY.md").write_text(md, encoding="utf-8")
    log("\n" + md)
    log(f"[done] saved full Class-B report -> {report_path}")


if __name__ == "__main__":
    main()
