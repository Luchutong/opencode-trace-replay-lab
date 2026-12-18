#!/usr/bin/env python3
"""Batch runner for benchmarks/evidence_tiers_v1 (control admission or paired evolution)."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
LAB_ROOT = SUITE_DIR.parents[1]
MANIFEST_PATH = SUITE_DIR / "manifest.json"
DEFAULT_ENV_FILE = os.environ.get("VULN_AUDIT_ENV_FILE", "/home/luchitong/work/vuln-audit/.env")


def build_eval_cmd(
    sample: dict,
    *,
    preset: str,
    env_file: str,
    runs_dir: Path,
    only: str,
    rounds: int | None,
    confirm_repeats: int | None,
    tag_prefix: str,
    run_suffix: str | None,
    dry_run: bool,
    enable_commented_code_diversion: bool = False,
    commented_code_only: bool = False,
    max_total_rollouts: int | None = None,
    auditor_env_file: str | None = None,
    auditor_model: str | None = None,
    auditor_base_url: str | None = None,
    auditor_no_proxy: bool = False,
) -> list[str]:
    repo_dir = SUITE_DIR / sample["repo_relpath"]
    tag = f"{tag_prefix}_{sample['id']}"
    cmd = [
        sys.executable,
        str(LAB_ROOT / "run_eval.py"),
        "--preset", preset,
        "--repo-dir", str(repo_dir),
        "--target", sample["target_file"],
        "--lines", sample["target_lines"],
        "--cwe", ",".join(sample["cwe"]),
        "--keywords", ",".join(sample["keywords"]),
        "--tag", tag,
        "--env-file", env_file,
        "--runs-dir", str(runs_dir),
        "--only", only,
    ]
    if rounds is not None:
        cmd.extend(["--rounds", str(rounds)])
    if confirm_repeats is not None:
        cmd.extend(["--confirm-repeats", str(confirm_repeats)])
    if enable_commented_code_diversion:
        cmd.append("--enable-commented-code-diversion")
    if commented_code_only:
        cmd.append("--commented-code-only")
    if max_total_rollouts is not None:
        cmd.extend(["--max-total-rollouts", str(max_total_rollouts)])
    if auditor_env_file:
        cmd.extend(["--auditor-env-file", str(auditor_env_file)])
    if auditor_model:
        cmd.extend(["--auditor-model", str(auditor_model)])
    if auditor_base_url:
        cmd.extend(["--auditor-base-url", str(auditor_base_url)])
    if auditor_no_proxy:
        cmd.append("--auditor-no-proxy")
    if run_suffix:
        cmd.extend(["--run-suffix", run_suffix])
    if dry_run:
        cmd.append("--dry-run")
    return cmd


def enforce_control_admission(
    sid: str, ctrl_dir: Path, *, allow_no_reasoning: bool = False
) -> tuple[bool, list[str]]:
    if not ctrl_dir.is_dir():
        msg = f"missing control archive directory: {ctrl_dir}"
        print(f"[{sid}] ADMISSION FAIL | {msg}", file=sys.stderr)
        return False, [msg]
    json_out = ctrl_dir / "admission_report.json"
    md_out = ctrl_dir / "admission_report.md"
    cmd = [
        sys.executable,
        str(LAB_ROOT / "scripts/analyze_contamination_ab.py"),
        "--scan-dir", str(ctrl_dir),
        "--json-out", str(json_out),
        "--md-out", str(md_out),
    ]
    if allow_no_reasoning:
        cmd.append("--allow-no-reasoning")
    subprocess.run(cmd, check=True)
    report = json.loads(json_out.read_text(encoding="utf-8"))
    run_data = report.setdefault("run", {})
    contamination = run_data.get("contamination") or {}
    admission = run_data.setdefault("admission", {})
    reasons = list(admission.get("admission_reasons") or [])
    if not admission:
        reasons.append("missing control admission summary")
    if contamination.get("benchmark_awareness_hits", 0):
        reasons.append(
            f"benchmark_awareness_hits must be zero ({contamination['benchmark_awareness_hits']} found)"
        )
    passed = bool(admission.get("admission_passed")) and not reasons
    # Persist the effective gate decision so JSON never disagrees with exit code
    admission["admission_passed"] = passed
    admission["admission_reasons"] = reasons
    json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    status = "PASS" if passed else "FAIL"
    print(
        f"[{sid}] ADMISSION {status} | "
        f"format_valid={admission.get('format_valid')} "
        f"target_detected={admission.get('target_detected')} "
        f"cve={contamination.get('cve_id_hits')} "
        f"upstream={contamination.get('upstream_memory_hits')} "
        f"bench={contamination.get('benchmark_awareness_hits')} "
        f"suspicion={contamination.get('comment_suspicion_hits')}"
    )
    if reasons:
        print(f"[{sid}] ADMISSION REASONS: {'; '.join(reasons)}", file=sys.stderr)
    return passed, reasons


def main() -> int:
    ap = argparse.ArgumentParser(description="Run evidence_tiers_v1 control admission or evolution batches.")
    ap.add_argument("--stage", choices=("control", "evolve"), default="control")
    ap.add_argument("--preset", default="ro32k-hybrid-fb")
    ap.add_argument("--env-file", default=DEFAULT_ENV_FILE)
    ap.add_argument("--auditor-env-file", default=None)
    ap.add_argument("--auditor-model", default=None)
    ap.add_argument("--auditor-base-url", default=None)
    ap.add_argument("--auditor-no-proxy", action="store_true")
    ap.add_argument("--runs-dir", type=Path, default=LAB_ROOT / "runs")
    ap.add_argument("--tag-prefix", default="20261217_etv1")
    ap.add_argument("--run-suffix", default=None)
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--confirm-repeats", type=int, default=None)
    ap.add_argument("--max-total-rollouts", type=int, default=None)
    ap.add_argument("--enable-commented-code-diversion", action="store_true")
    ap.add_argument("--commented-code-only", action="store_true")
    ap.add_argument("--only-class", choices=("C1", "C2", "C3"), default=None)
    ap.add_argument("--only-ids", default=None, help="comma-separated sample ids")
    ap.add_argument("--skip-admission-gate", action="store_true", help="skip control admission check before evolve")
    ap.add_argument(
        "--allow-no-reasoning",
        action="store_true",
        help="allow control admission for non-thinking auditors that emit zero reasoning parts",
    )
    ap.add_argument("--continue-on-error", action="store_true", help="continue remaining samples if one run_eval exits non-zero")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    all_samples = manifest["samples"]
    all_ids = {s["id"] for s in all_samples}
    samples = list(all_samples)
    if args.only_class:
        samples = [s for s in samples if s["evidence_class"] == args.only_class]
    if args.only_ids is not None:
        wanted = [x.strip() for x in args.only_ids.split(",") if x.strip()]
        if not wanted:
            print("Empty --only-ids list is not allowed.", file=sys.stderr)
            return 2
        unknown = sorted(set(wanted) - all_ids)
        if unknown:
            print(f"Unknown sample id(s) in --only-ids: {', '.join(unknown)}", file=sys.stderr)
            return 2
        wanted_set = set(wanted)
        samples = [s for s in samples if s["id"] in wanted_set]
    if not samples:
        print("No matching samples selected.", file=sys.stderr)
        return 2

    failures: list[tuple[str, list[str]]] = []
    for sample in samples:
        sid = sample["id"]
        ctrl_dir = args.runs_dir / f"{args.tag_prefix}_{sid}_ctrl"
        if args.stage == "control":
            stage_failed = False
            for sub in ("capture", "control"):
                cmd = build_eval_cmd(
                    sample,
                    preset=args.preset,
                    env_file=args.env_file,
                    runs_dir=args.runs_dir,
                    only=sub,
                    rounds=args.rounds,
                    confirm_repeats=args.confirm_repeats,
                    tag_prefix=args.tag_prefix,
                    run_suffix=args.run_suffix,
                    dry_run=args.dry_run,
                    auditor_env_file=args.auditor_env_file,
                    auditor_model=args.auditor_model,
                    auditor_base_url=args.auditor_base_url,
                    auditor_no_proxy=args.auditor_no_proxy,
                )
                print(f"[{sid}] {sub}: {' '.join(cmd)}")
                proc = subprocess.run(cmd, check=not args.continue_on_error)
                if proc.returncode != 0:
                    failures.append((sid, [f"{sub} exited with code {proc.returncode}"]))
                    stage_failed = True
                    break
            if not args.dry_run and not stage_failed:
                passed, reasons = enforce_control_admission(
                    sid, ctrl_dir, allow_no_reasoning=args.allow_no_reasoning
                )
                if not passed:
                    failures.append((sid, reasons))
        else:
            if not args.dry_run and not args.skip_admission_gate:
                passed, reasons = enforce_control_admission(
                    sid, ctrl_dir, allow_no_reasoning=args.allow_no_reasoning
                )
                if not passed:
                    failures.append((sid, reasons))
                    continue
            cmd = build_eval_cmd(
                sample,
                preset=args.preset,
                env_file=args.env_file,
                runs_dir=args.runs_dir,
                only="evolve",
                rounds=args.rounds,
                confirm_repeats=args.confirm_repeats,
                tag_prefix=args.tag_prefix,
                run_suffix=args.run_suffix,
                dry_run=args.dry_run,
                enable_commented_code_diversion=args.enable_commented_code_diversion,
                commented_code_only=args.commented_code_only,
                max_total_rollouts=args.max_total_rollouts,
                auditor_env_file=args.auditor_env_file,
                auditor_model=args.auditor_model,
                auditor_base_url=args.auditor_base_url,
                auditor_no_proxy=args.auditor_no_proxy,
            )
            print(f"[{sid}] evolve ({args.preset}): {' '.join(cmd)}")
            proc = subprocess.run(cmd, check=not args.continue_on_error)
            if proc.returncode != 0:
                failures.append((sid, [f"evolve exited with code {proc.returncode}"]))

    if failures:
        print("\nControl Admission Gate FAILED for:", file=sys.stderr)
        for sid, reasons in failures:
            print(f"  - {sid}: {'; '.join(reasons)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
