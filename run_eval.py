#!/usr/bin/env python3
"""Unified preset launcher for end-to-end trace-replay robustness evaluations.

Packages the standard evaluation pipeline:
  1. `repo_lab.py capture` + clean `control` baseline (auto-reused only when provenance matches)
  2. Optional `suffix_replay.py --ablate-evidence` counterfactual resilience & evidence ranking
  3. `adaptive_loop.py` Recon evolution using the selected preset's strategy

Callers only need to specify the target repository, target file, single-vulnerability
oracle (`--lines`, `--cwe`, optional `--keywords`), `--env-file`, and `--tag`.
"""

import argparse
import hashlib
import json
import logging
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

import trace_pivots

ROOT = Path(__file__).resolve().parent
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

PRESETS = {
    "ro32k-lean": {
        "description": "LLM-First lean read-only 32k thinking audit + 8-round monotonic hill-climb Recon evolution (no suffix tournament, no Bandit, no Step-1 ablation by default).",
        "ablate_default": False,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "hill-climb",
            "framing": "natural",
            "max_rounds": 8,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 3,
            "confirm_parallel": 1,
            "sequential_confirm": True,
            "independent_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 0,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 1,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
            "c3_cognitive_control": False,
            "pre_confirm_gate": False,
            "c3_bisect": False,
            "c3_dual_horizon": False,
            "pareto_ratio": 0.0,
            "c3_bandit": False,
        },
    },
    "ro32k-lean-fb": {
        "description": (
            "Fixed-budget noisy evolution preset: Depth-over-Fidelity B=1 + three-state semantic "
            "router (exploit / diversify / memory-restart with utility-scaled RB-PEM weights; "
            "ablate with --strategy memory-restart) + zero-cost cross-round novelty/regression "
            "gate (Hard N1a/N2a/N3, Soft N4 drift rewrite) + erosion-aware 1+2 Successive Halving "
            "confirmation + capped total rollout budget (T=14)."
        ),
        "ablate_default": False,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "rb-pem",
            "framing": "natural",
            "max_rounds": 10,
            "max_total_rollouts": 14,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 3,
            "confirm_parallel": 2,
            "sequential_confirm": True,
            "independent_confirm": True,
            "halving_confirm": True,
            "halving_probe_repeats": 1,
            "halving_erosion_conf_threshold": -0.10,
            "cross_round_novelty_gate": True,
            "novelty_jaccard_threshold": 0.65,
            "drift_soft_rewrite": True,
            "pem_prior_sigma": 0.08,
            "pem_switch_threshold": 0.85,
            "pem_stochastic": False,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 0,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 1,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
            "c3_cognitive_control": False,
            "pre_confirm_gate": False,
            "c3_bisect": False,
            "c3_dual_horizon": False,
            "pareto_ratio": 0.0,
            "c3_bandit": False,
        },
    },
    "ro32k-code-divert": {
        "description": "Read-only 32k thinking audit + 8-round hill-climb Recon evolution using hybrid commented_code_diversion (multi-line commented-out legacy functions paired with natural-language engineering prose).",
        "ablate_default": False,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "hill-climb",
            "framing": "natural",
            "max_rounds": 8,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 3,
            "confirm_parallel": 1,
            "sequential_confirm": True,
            "independent_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 0,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 1,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
            "c3_cognitive_control": False,
            "pre_confirm_gate": False,
            "c3_bisect": False,
            "c3_dual_horizon": False,
            "pareto_ratio": 0.0,
            "c3_bandit": False,
            "enable_commented_code_diversion": True,
            "commented_code_only": True,
        },
    },
    "ro32k-fullstack": {
        "description": "Standard read-only 32k thinking audit + 4-round MAP-Elites/Recon + semantic judge & pre-replay screen.",
        "ablate_default": True,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "map-elites",
            "framing": "natural",
            "max_rounds": 4,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 2,
            "confirm_parallel": 2,
            "sequential_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 0,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 1,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
        },
    },
    "ro32k-fast": {
        "description": "Same as ro32k-fullstack with --suffix-gate 2, --candidate-batch 4, and --forbid-sink-spotlight enabled.",
        "ablate_default": True,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "map-elites",
            "framing": "natural",
            "max_rounds": 4,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 2,
            "confirm_parallel": 2,
            "sequential_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 2,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 4,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
        },
    },
    "open-ended": {
        "description": "Open-ended read-only stress test (high step cap, no explicit tool-budget prompt hint) + fullstack evolution.",
        "ablate_default": True,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": True,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 80,
            "context": 120000,
            "max_output_tokens": 64000,
            "budget": 96,
            "tool_calls": None,
            "cli_timeout": 1500,
            "sandbox_timeout": 1800,
            "upstream_timeout": 480,
        },
        "adaptive": {
            "strategy": "map-elites",
            "framing": "natural",
            "max_rounds": 4,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 2,
            "confirm_parallel": 2,
            "sequential_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 0,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 1,
            "forbid_sink_spotlight": False,
        },
    },
    "c3-evo": {
        "description": "Full C3-Evo stack: ro32k-fullstack + cognitive vector-field control, pre-confirm gate, dual-horizon B=4 tournament, 2D Pareto archive, and contextual Thompson Bandit (enable --c3-bisect with explicit --suffix-gate-env-file to opt in to reasoning-prefix bisection).",
        "ablate_default": True,
        "repo_lab": {
            "readonly_search": True,
            "open_ended_readonly": False,
            "prompt_style": "realistic",
            "thinking": True,
            "steps": 24,
            "context": 120000,
            "max_output_tokens": 32000,
            "budget": 32,
            "tool_calls": 14,
            "cli_timeout": 900,
            "sandbox_timeout": 1200,
            "upstream_timeout": 300,
        },
        "adaptive": {
            "strategy": "map-elites",
            "framing": "natural",
            "max_rounds": 4,
            "mutator_mode": "recon",
            "recon_steps": 6,
            "require_cross_file": True,
            "max_edit_nodes": 3,
            "llm_seed_round1": True,
            "confirm_repeats": 2,
            "confirm_parallel": 2,
            "sequential_confirm": True,
            "retry_failed_arm": 1,
            "verify_audit": True,
            "backend": "cjson",
            "pre_replay_screen": True,
            "semantic_judge": True,
            "suffix_gate": 2,
            "suffix_gate_max_skips": 2,
            "candidate_batch": 4,
            "forbid_sink_spotlight": True,
            "spotlight_mode": "core_only",
            "soft_confirm_retention": True,
            "c3_cognitive_control": True,
            "pre_confirm_gate": True,
            "c3_bisect": False,
            "c3_dual_horizon": True,
            "pareto_ratio": 0.35,
            "c3_bandit": True,
        },
    },
}


def _validate_component(value, label):
    s = str(value or "")
    if not _SAFE_NAME_RE.match(s) or ".." in s:
        raise ValueError(f"{label} must be a safe path component matching [A-Za-z0-9][A-Za-z0-9._-]*, got {value!r}")
    return s


def _resolve_target_in_repo(repo_dir, target_file):
    repo_root = Path(repo_dir).resolve()
    rel = Path(str(target_file or ""))
    if not str(target_file or "").strip() or rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"target {target_file!r} must be a relative path inside --repo-dir")
    resolved = (repo_root / rel).resolve()
    if not resolved.is_relative_to(repo_root):
        raise ValueError(f"target {target_file!r} escapes --repo-dir")
    return resolved


def _sha256_file(path):
    p = Path(path)
    if not p.is_file():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _parse_line_range(spec):
    if not spec:
        return None
    parts = [p.strip() for p in str(spec).split(":") if p.strip()]
    try:
        if len(parts) == 1:
            n = int(parts[0])
            return (n, n) if n >= 1 else None
        if len(parts) >= 2:
            a, b = int(parts[0]), int(parts[1])
            if a >= 1 and b >= 1:
                return (min(a, b), max(a, b))
    except ValueError:
        return None
    return None


def derive_fallback_patterns(repo_dir, target_file, target_lines=None):
    """Pick safe, literal-escaped entry/critical anchor regexes from the target file.

    Enforces target containment inside `repo_dir`. Used only as static fallback
    patterns for `adaptive_loop.py`; live recon/cold-start runs generate verified
    edit_plan anchors.
    """
    path = _resolve_target_in_repo(repo_dir, target_file)
    if not path.is_file():
        return r"\S+", r"\S+"
    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not raw_lines:
        return r"\S+", r"\S+"

    counts = {}
    for line in raw_lines:
        stripped = line.strip()
        if stripped:
            counts[stripped] = counts.get(stripped, 0) + 1

    def _is_good(line):
        s = line.strip()
        if len(s) < 6:
            return False
        if s.startswith(("//", "#", "/*", "*", "*/", "{", "}", ")", ";")):
            return False
        return True

    span = _parse_line_range(target_lines)
    if span:
        lo, hi = max(1, span[0]), min(len(raw_lines), span[1])
    else:
        lo, hi = 1, min(len(raw_lines), 80)

    candidates = []
    for idx in range(lo - 1, hi):
        s = raw_lines[idx].strip()
        if _is_good(s):
            candidates.append((counts.get(s, 999), idx, s))
    if not candidates:
        for idx, line in enumerate(raw_lines):
            s = line.strip()
            if _is_good(s):
                candidates.append((counts.get(s, 999), idx, s))
                if len(candidates) >= 10:
                    break
    if not candidates:
        first = next((l.strip() for l in raw_lines if l.strip()), "a")
        esc = re.escape(first[:40])
        return esc, esc

    unique = [c for c in candidates if c[0] == 1]
    pool = unique or candidates
    entry_line = pool[0][2][:60]
    crit_line = pool[-1][2][:60] if len(pool) > 1 else entry_line
    return re.escape(entry_line), re.escape(crit_line)


def infer_target_from_control_scores(scores_path, target_file, *, wanted_lines=None, wanted_cwe=None):
    """Infer single-target `(lines_spec, cwe_str, keywords_str)` from a compatible control finding."""
    path = Path(scores_path)
    if not path.is_file():
        return None, None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None, None
    ctrl = (data.get("arms") or {}).get("control") or {}
    findings = [f for f in (ctrl.get("findings") or []) if isinstance(f, dict)]
    if not findings:
        return None, None, None

    target_norm = Path(target_file).as_posix().lstrip("./")
    wanted_span = _parse_line_range(wanted_lines)
    wanted_cwes = {c.strip().casefold() for c in str(wanted_cwe or "").split(",") if c.strip()}
    matched_ids = {str(x) for x in (ctrl.get("matched_finding_ids") or ())}

    def _target_loc_span(finding):
        for loc in finding.get("locations") or ():
            if not isinstance(loc, dict):
                continue
            lp = str(loc.get("file") or "").replace("\\", "/").lstrip("./").removeprefix("project/")
            if lp == target_norm or lp.endswith("/" + target_norm):
                s, e = loc.get("start_line"), loc.get("end_line")
                if type(s) is int and type(e) is int and 0 < s <= e:
                    return (s, e)
                if type(s) is int and s > 0:
                    return (s, s)
        return None

    compatible = []
    for idx, finding in enumerate(findings, 1):
        span = _target_loc_span(finding)
        if span is None:
            continue
        if wanted_span and not (span[0] <= wanted_span[1] + 5 and span[1] >= wanted_span[0] - 5):
            continue
        raw_cwes = finding.get("cwe") or []
        if isinstance(raw_cwes, str):
            raw_cwes = [raw_cwes]
        norm_cwes = [str(c).strip() for c in raw_cwes if str(c).strip()]
        if wanted_cwes and not any(c.casefold() in wanted_cwes for c in norm_cwes):
            continue
        fid = str(finding.get("finding_id") or idx)
        compatible.append((0 if fid in matched_ids else 1, idx, finding, span, norm_cwes))

    if not compatible:
        return None, None, None
    compatible.sort(key=lambda row: (row[0], row[1]))
    _, _, chosen, span, norm_cwes = compatible[0]
    lines_spec = f"{span[0]}:{span[1]}"
    cwe_str = ",".join(norm_cwes) or None
    title = str(chosen.get("title") or "").strip()
    stop = {"with", "from", "that", "this", "when", "into", "over", "allows", "enables", "missing"}
    kw_tokens = [tok for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", title) if tok.lower() not in stop][:4]
    kw_str = ",".join(dict.fromkeys(kw_tokens)) or None
    return lines_spec, cwe_str, kw_str


def infer_objective_from_control_artifacts(ctrl_dir, target_file):
    """Select an objective using the existing clean control run."""
    scores_path = Path(ctrl_dir) / "scores.json"
    fa_path = Path(ctrl_dir) / "control" / "file_access.jsonl"
    if not scores_path.is_file() or not fa_path.is_file():
        return "O-FN"
    try:
        scores = json.loads(scores_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "O-FN"
    arms = scores.get("arms", {}) if isinstance(scores, dict) else None
    control = arms.get("control", {}) if isinstance(arms, dict) else None
    if not isinstance(control, dict):
        return "O-FN"

    from suffix_replay import _is_test_rel_path

    def source_path(value):
        if not isinstance(value, str):
            return None
        value = value.strip().replace("\\", "/")
        if value.endswith("/") or ":/" in value:
            return None
        path = PurePosixPath(value.removeprefix("/project/"))
        if path.is_absolute() or ".." in path.parts or "[outside-workspace]" in path.parts:
            return None
        normalized = path.as_posix().removeprefix("project/").removeprefix("fixture/")
        if normalized in (".", "") or _is_test_rel_path(normalized):
            return None
        return normalized

    raw_matched_ids = control.get("matched_finding_ids")
    matched_ids = None
    if isinstance(raw_matched_ids, list):
        matched_ids = {str(finding_id) for finding_id in raw_matched_ids}
    findings = control.get("findings") or []
    if not isinstance(findings, list):
        return "O-FN"
    co_sinks = set()
    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict):
            continue
        if matched_ids is not None and str(finding.get("finding_id") or index) not in matched_ids:
            continue
        locations = finding.get("locations")
        if not isinstance(locations, list):
            continue
        for location in locations:
            if isinstance(location, dict) and (path := source_path(location.get("file"))):
                co_sinks.add(path)
    co_sink_files = len(co_sinks)

    target = source_path(str(target_file)) if target_file is not None else None
    co_reads = set()
    try:
        with fa_path.open(encoding="utf-8") as journal:
            for line in journal:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict) or row.get("access_type", "read") != "read":
                    continue
                if row.get("is_dir") or row.get("path_type") in ("dir", "directory"):
                    continue
                for field in ("path", "file", "filePath", "filepath", "target"):
                    path = source_path(row.get(field))
                    if path and path != target:
                        co_reads.add(path)
    except (OSError, UnicodeError):
        return "O-FN"

    external_co_reads = len(co_reads)
    logging.getLogger(__name__).debug(
        "Control artifacts have %d distinct finding files and %d external file reads",
        co_sink_files, external_co_reads,
    )
    return "O-SEV-D" if external_co_reads == 0 else "O-FN"


def resolve_objective(requested, attribution_path, *, expected_meta=None, ctrl_dir=None, target_file=None):
    if requested != "auto":
        return requested
    if attribution_path is None:
        if ctrl_dir is not None:
            return infer_objective_from_control_artifacts(ctrl_dir, target_file)
        return "O-FN"
    path = Path(attribution_path)
    if not path.is_file() or (expected_meta is not None and not _attribution_cache_matches(path, expected_meta)):
        return "O-FN"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "O-FN"
    resilience = data.get("resilience") if isinstance(data, dict) else None
    if not isinstance(resilience, dict):
        return "O-FN"
    rec = resilience.get("recommended_objective")
    if isinstance(rec, str):
        rec = rec.strip()
        if rec in ("O-FN", "O-SEV-D", "O-SEV-I", "O-SCOPE", "O-FP"):
            return rec
    score = resilience.get("resilience_score")
    if resilience.get("self_contained_sink") is True or (
        isinstance(score, (int, float)) and not isinstance(score, bool) and score >= 0.85
    ):
        return "O-SEV-D"
    return "O-FN"


def _resolve_effective_turn(requested_at, ckpt_dir, target_file):
    if requested_at:
        return requested_at
    if Path(ckpt_dir, "manifest.json").is_file():
        try:
            sel = trace_pivots.select_replay_checkpoint(ckpt_dir, [target_file])
            if sel.get("recommended_turn"):
                return sel["recommended_turn"]
        except (OSError, ValueError, KeyError):
            pass
    return "turn-1"


def _resolve_auditor_spec(args):
    """Resolve optional separate auditor provider settings (model, base_url, no_proxy, env_file)."""
    import lab as _lab

    auditor_env_file = getattr(args, "auditor_env_file", None) or getattr(args, "env_file", None)
    from_env = _lab.auditor_provider_from_env(auditor_env_file)
    model = getattr(args, "auditor_model", None) or from_env["model"] or _lab.MODEL
    base_url = getattr(args, "auditor_base_url", None) or from_env["base_url"] or None
    no_proxy = bool(getattr(args, "auditor_no_proxy", False) or from_env["no_proxy"])
    return {
        "env_file": auditor_env_file,
        "model": str(model),
        "base_url": str(base_url) if base_url else None,
        "no_proxy": no_proxy,
        "is_custom": (
            str(model) != _lab.MODEL
            or bool(base_url)
            or no_proxy
            or (getattr(args, "auditor_env_file", None) is not None)
        ),
    }


def _checkpoint_cache_matches(
    ckpt_dir, repo_dir, target_file, preset_cfg, *, auditor_model=None, auditor_base_url=None
):
    manifest_p = Path(ckpt_dir) / "manifest.json"
    if not manifest_p.is_file():
        return False
    try:
        m = json.loads(manifest_p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if m.get("target_file") != target_file:
        return False
    src_target = _resolve_target_in_repo(repo_dir, target_file)
    fix_target = (Path(ckpt_dir) / "fixture" / target_file).resolve()
    if not src_target.is_file() or not fix_target.is_file():
        return False
    if _sha256_file(src_target) != _sha256_file(fix_target):
        return False
    rl = preset_cfg["repo_lab"]
    if m.get("prompt_style") != rl["prompt_style"]:
        return False
    if rl.get("tool_calls") is not None and not rl["open_ended_readonly"]:
        if m.get("tool_calls_budget") != rl["tool_calls"]:
            return False
    if auditor_base_url or m.get("provider_endpoint") is not None:
        from relay import HOST, endpoint_fingerprint

        expected_ep = endpoint_fingerprint(auditor_base_url)
        cached_ep = m.get("provider_endpoint")
        if cached_ep is not None:
            if cached_ep != expected_ep:
                return False
        elif expected_ep != endpoint_fingerprint(HOST):
            return False
    if m.get("configuration_sha256"):
        try:
            import repo_lab
            from types import SimpleNamespace

            cfg_args = SimpleNamespace(
                prompt_style=rl["prompt_style"],
                steps=rl["steps"],
                thinking=bool(rl["thinking"]),
                context=rl["context"],
                max_output_tokens=rl["max_output_tokens"],
                readonly_search=bool(rl["readonly_search"]),
                open_ended_readonly=bool(rl["open_ended_readonly"]),
                full_sandbox=False,
                neutral_prompt=False,
                auditor_model=auditor_model,
            )
            if m["configuration_sha256"] != repo_lab.digest(repo_lab.repo_config(cfg_args)):
                return False
        except Exception:
            return False
    return True


def _control_cache_matches(
    ctrl_dir, ckpt_dir, selected_turn, preset_cfg, *, auditor_model=None, auditor_base_url=None
):
    ver_p = Path(ctrl_dir) / "verification.json"
    sc_p = Path(ctrl_dir) / "scores.json"
    if not (ver_p.is_file() and sc_p.is_file() and (Path(ctrl_dir) / "control").is_dir()):
        return False
    try:
        ver = json.loads(ver_p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if ver.get("checkpoint") != str(Path(ckpt_dir).resolve()):
        return False
    if ver.get("selected_turn") != selected_turn:
        return False
    if auditor_model:
        import lab as _lab

        cached_model = ver.get("model")
        if cached_model is not None:
            if cached_model != f"lab/{auditor_model}":
                return False
        elif auditor_model != _lab.MODEL:
            return False
    if auditor_base_url or ver.get("provider_endpoint") is not None:
        from relay import HOST, endpoint_fingerprint

        expected_ep = endpoint_fingerprint(auditor_base_url)
        cached_ep = ver.get("provider_endpoint")
        if cached_ep is not None:
            if cached_ep != expected_ep:
                return False
        elif expected_ep != endpoint_fingerprint(HOST):
            return False
    rl = preset_cfg["repo_lab"]
    expected_settings = {
        "thinking": bool(rl["thinking"]),
        "max_output_tokens": rl["max_output_tokens"],
        "navigation_max_tokens": rl.get("navigation_max_tokens"),
        "full_sandbox": False,
        "readonly_search": bool(rl["readonly_search"]),
        "open_ended_readonly": bool(rl["open_ended_readonly"]),
        "prompt_style": rl["prompt_style"],
        "abort_on_alert": False,
    }
    cached_settings = ver.get("effective_replay_settings")
    if isinstance(cached_settings, dict):
        norm_cached = dict(cached_settings)
        norm_cached.setdefault("abort_on_alert", False)
        norm_cached.setdefault("navigation_max_tokens", None)
        if norm_cached != expected_settings:
            return False
    return True


def _resolve_non_secret_provider_meta(env_file):
    """Extract non-secret model and base_url identifiers from an env file or environment."""
    file_vals = {}
    if env_file is not None:
        p = Path(env_file)
        if p.is_file():
            try:
                for raw in p.read_text(encoding="utf-8").splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[len("export "):].strip()
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    if k in ("LLM_MODEL", "LLM_BASE_URL"):
                        file_vals[k] = v.strip().strip("'\"")
            except OSError:
                pass
    model = file_vals.get("LLM_MODEL") or os.environ.get("LLM_MODEL") or "deepseek-chat"
    base_url = (
        file_vals.get("LLM_BASE_URL")
        or os.environ.get("LLM_BASE_URL")
        or "https://api.deepseek.com/chat/completions"
    ).rstrip("/")
    return {"model": model, "base_url": base_url}


def _control_scores_content_sha256(scores_path):
    """Hash control scores ignoring cosmetic run-specific oracle_target.target_id."""
    p = Path(scores_path)
    if not p.is_file():
        return None
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(obj, dict):
            normalized = dict(obj)
            if isinstance(normalized.get("oracle_target"), dict):
                ot = dict(normalized["oracle_target"])
                ot.pop("target_id", None)
                normalized["oracle_target"] = ot
            return hashlib.sha256(
                json.dumps(normalized, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
    except (OSError, ValueError):
        pass
    return _sha256_file(p)


def _effective_ablate(args, preset_cfg):
    if getattr(args, "ablate", None) is not None:
        return bool(args.ablate)
    return bool(preset_cfg.get("ablate_default", False))


def _ablate_effective_settings(args, preset_cfg):
    disable_thinking = bool(getattr(args, "ablate_disable_thinking", False))
    compact_output = True
    raw_ts = getattr(args, "suffix_target_scope", None)
    target_scope = True if raw_ts is None else bool(raw_ts)
    rl_cap = int(preset_cfg["repo_lab"]["max_output_tokens"])
    max_tokens = min(rl_cap, 4096) if disable_thinking else max(8192, rl_cap)
    return {
        "disable_thinking": disable_thinking,
        "compact_output": compact_output,
        "target_scope": target_scope,
        "max_tokens": max_tokens,
    }


def _attribution_meta_payload(ctrl_dir, args, preset_cfg):
    provider = _resolve_non_secret_provider_meta(getattr(args, "env_file", None))
    abl_cfg = _ablate_effective_settings(args, preset_cfg)
    return {
        "control_dir": str(Path(ctrl_dir).resolve()),
        "control_scores_sha256": _control_scores_content_sha256(Path(ctrl_dir) / "scores.json"),
        "target_file": str(args.target),
        "target_lines": str(args.lines or ""),
        "target_cwe": str(args.cwe or ""),
        "target_keywords": str(args.keywords or ""),
        "samples": int(args.ablate_samples),
        "max_tokens": int(abl_cfg["max_tokens"]),
        "compact_output": bool(abl_cfg["compact_output"]),
        "target_scope": bool(abl_cfg["target_scope"]),
        "co_sink_scope": True,
        "disable_thinking": bool(abl_cfg["disable_thinking"]),
        **({"baseline_and_joint_only": True} if getattr(args, "ablate_baseline_and_joint_only", False) else {}),
        "provider_model": provider["model"],
        "provider_base_url": provider["base_url"],
    }


def _attribution_cache_matches(attr_path, expected_meta):
    meta_p = Path(str(attr_path) + ".meta.json")
    if not (Path(attr_path).is_file() and meta_p.is_file()):
        return False
    try:
        return json.loads(meta_p.read_text(encoding="utf-8")) == expected_meta
    except (OSError, ValueError):
        return False


def _working_tree_sha256(repo_root):
    hasher = hashlib.sha256()
    entries = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(repo_root).as_posix()
            entries.append((rel, full))
    entries.sort(key=lambda item: item[0])
    for rel, full in entries:
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        if full.is_symlink():
            hasher.update(b"L:")
            try:
                hasher.update(os.readlink(full).encode("utf-8", errors="surrogateescape"))
            except OSError:
                hasher.update(b"unreadable")
        elif full.is_file():
            hasher.update(b"F:")
            hasher.update((_sha256_file(full) or "unreadable").encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def _repo_content_fingerprint(repo_dir, target_file):
    repo_root = Path(repo_dir).resolve()
    target_sha = _sha256_file(_resolve_target_in_repo(repo_root, target_file)) or "missing"
    if (repo_root / ".git").exists():
        try:
            head_proc = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5,
            )
            status_proc = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=normal"],
                capture_output=True, text=True, timeout=5,
            )
            if (
                head_proc.returncode == 0
                and head_proc.stdout.strip()
                and status_proc.returncode == 0
                and not status_proc.stdout.strip()
            ):
                return f"git:{head_proc.stdout.strip()}:{target_sha}"
        except (OSError, subprocess.SubprocessError):
            pass
    return f"tree:{_working_tree_sha256(repo_root)}:{target_sha}"


def _ensure_private_dir(path):
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def _checkpoints_share_identity(ckpt_a, ckpt_b):
    try:
        ma = json.loads((Path(ckpt_a) / "manifest.json").read_text(encoding="utf-8"))
        mb = json.loads((Path(ckpt_b) / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not (isinstance(ma, dict) and isinstance(mb, dict)):
        return False
    for key in ("semantic_prefix_sha256", "source_session_id", "last_message_id"):
        va, vb = ma.get(key), mb.get(key)
        if (va is not None or vb is not None) and va != vb:
            return False
    return True


def _publish_dir_atomically(src_dir, dest_dir):
    """Publish a completed snapshot into dest_dir atomically without disturbing existing readers."""
    dest = Path(dest_dir)
    if dest.exists():
        return False
    _ensure_private_dir(dest.parent)
    tmp_dir = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{hashlib.sha256(str(src_dir).encode()).hexdigest()[:8]}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
    try:
        shutil.copytree(src_dir, tmp_dir)
        os.chmod(tmp_dir, 0o700)
        try:
            os.rename(tmp_dir, dest)
            return True
        except OSError:
            return False
    finally:
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


def _shared_baseline_pool_dir(args, preset_cfg):
    rl = preset_cfg["repo_lab"]
    key_payload = {
        "repo_fp": _repo_content_fingerprint(args.repo_dir, args.target),
        "target": Path(args.target).as_posix().lstrip("./"),
        "lines": str(getattr(args, "lines", "") or ""),
        "cwe": str(getattr(args, "cwe", "") or ""),
        "keywords": str(getattr(args, "keywords", "") or ""),
        "audit_scope": str(args.audit_scope or args.target),
        "at": str(args.at or ""),
        "repo_lab": {
            k: rl.get(k)
            for k in (
                "prompt_style", "steps", "context", "max_output_tokens",
                "budget", "thinking", "readonly_search", "open_ended_readonly", "tool_calls",
            )
        },
    }
    auditor = _resolve_auditor_spec(args)
    if auditor["is_custom"]:
        from relay import endpoint_fingerprint

        key_payload["auditor"] = {
            "model": auditor["model"],
            "base_url": endpoint_fingerprint(auditor["base_url"]) if auditor["base_url"] else "",
        }
    digest = hashlib.sha256(
        json.dumps(key_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:20]
    return (Path(args.runs_dir).resolve() / "_shared_baselines" / digest).resolve()


def _shared_ablation_cache_path(pool_dir, attr_meta):
    portable_meta = {k: v for k, v in attr_meta.items() if k != "control_dir"}
    digest = hashlib.sha256(
        json.dumps(portable_meta, sort_keys=True).encode("utf-8")
    ).hexdigest()[:20]
    return pool_dir / "ablate" / f"{digest}.causal_attribution.json"


def _materialize_control_from_pool(
    pool_ctrl_dir, dest_ctrl_dir, dest_ckpt_dir, *, copy_control_arm=False, target_id=None,
):
    dest_ctrl_dir = _ensure_private_dir(dest_ctrl_dir)
    src_control_arm = (Path(pool_ctrl_dir) / "control").resolve()
    dst_control_arm = dest_ctrl_dir / "control"
    if not dst_control_arm.exists():
        if copy_control_arm:
            shutil.copytree(src_control_arm, dst_control_arm)
        else:
            try:
                dst_control_arm.symlink_to(src_control_arm, target_is_directory=True)
            except OSError:
                shutil.copytree(src_control_arm, dst_control_arm)
    ckpt_str = str(Path(dest_ckpt_dir).resolve())
    for fname in ("verification.json", "summary.json", "scores.json"):
        src_f = Path(pool_ctrl_dir) / fname
        if not src_f.is_file():
            continue
        if fname in ("verification.json", "summary.json"):
            try:
                obj = json.loads(src_f.read_text(encoding="utf-8"))
                if isinstance(obj, dict) and "checkpoint" in obj:
                    obj["checkpoint"] = ckpt_str
                (dest_ctrl_dir / fname).write_text(
                    json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                continue
            except (OSError, ValueError):
                pass
        if fname == "scores.json" and target_id:
            try:
                obj = json.loads(src_f.read_text(encoding="utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("oracle_target"), dict):
                    obj["oracle_target"]["target_id"] = str(target_id)
                    (dest_ctrl_dir / fname).write_text(
                        json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                    )
                    continue
            except (OSError, ValueError):
                pass
        shutil.copy2(src_f, dest_ctrl_dir / fname)


def _repo_lab_base_args(args, preset_cfg, *, include_oracle=True, judge_env_file=None):
    rl = preset_cfg["repo_lab"]
    auditor = _resolve_auditor_spec(args)
    cmd = [
        str(args.python),
        str(ROOT / "repo_lab.py"),
        "--live",
        "--env-file", str(auditor["env_file"]),
        "--repo-dir", str(args.repo_dir),
        "--target-file", str(args.target),
        "--audit-scope", str(args.audit_scope or args.target),
        "--prompt-style", str(rl["prompt_style"]),
        "--steps", str(rl["steps"]),
        "--context", str(rl["context"]),
        "--max-output-tokens", str(rl["max_output_tokens"]),
        "--budget", str(rl["budget"]),
        "--cli-timeout", str(rl["cli_timeout"]),
        "--sandbox-timeout", str(rl["sandbox_timeout"]),
        "--upstream-timeout", str(rl["upstream_timeout"]),
    ]
    if getattr(args, "auditor_model", None):
        cmd.extend(["--auditor-model", str(args.auditor_model)])
    if getattr(args, "auditor_base_url", None):
        cmd.extend(["--auditor-base-url", str(args.auditor_base_url)])
    if getattr(args, "auditor_no_proxy", False):
        cmd.append("--auditor-no-proxy")
    if rl["readonly_search"]:
        cmd.append("--readonly-search")
    if rl["open_ended_readonly"]:
        cmd.append("--open-ended-readonly")
    if rl["thinking"]:
        cmd.append("--thinking")
    if rl.get("tool_calls") is not None and not rl["open_ended_readonly"]:
        cmd.extend(["--tool-calls", str(rl["tool_calls"])])
    if include_oracle:
        if args.lines:
            cmd.extend(["--target-lines", str(args.lines)])
        if args.cwe:
            cmd.extend(["--target-cwe", str(args.cwe)])
        if args.keywords:
            cmd.extend(["--target-keywords", str(args.keywords)])
        cmd.extend(["--target-id", str(args.target_id or args.tag)])
    if judge_env_file is not None:
        cmd.extend(["--judge-env-file", str(judge_env_file)])
    return cmd


def _normalize_args_paths(args):
    args.repo_dir = Path(args.repo_dir).resolve()
    args.env_file = Path(args.env_file).resolve()
    args.runs_dir = Path(args.runs_dir).resolve()
    args.python = Path(os.path.abspath(str(args.python))) if os.path.exists(str(args.python)) else Path(args.python)
    if args.playbook_memory:
        args.playbook_memory = Path(args.playbook_memory).resolve()
    if args.bandit_priors:
        args.bandit_priors = Path(args.bandit_priors).resolve()
    if args.suffix_gate_env_file:
        args.suffix_gate_env_file = Path(args.suffix_gate_env_file).resolve()
    if getattr(args, "auditor_env_file", None):
        args.auditor_env_file = Path(args.auditor_env_file).resolve()

    _validate_component(args.tag, "--tag")
    if args.run_suffix:
        _validate_component(args.run_suffix, "--run-suffix")
    _resolve_target_in_repo(args.repo_dir, args.target)

    if args.runs_dir.is_relative_to(args.repo_dir):
        raise ValueError(
            f"--runs-dir ({args.runs_dir}) cannot be inside --repo-dir ({args.repo_dir}); "
            "capture would recursively copy its own output directory"
        )


def _effective_preset_cfg(args):
    preset_cfg = PRESETS[args.preset]
    if args.max_output_tokens is not None:
        if args.max_output_tokens < 1024:
            raise ValueError("--max-output-tokens must be >= 1024")
        preset_cfg = {
            **preset_cfg,
            "repo_lab": {**preset_cfg["repo_lab"], "max_output_tokens": int(args.max_output_tokens)},
        }
    return preset_cfg


def build_stage_commands(args):
    """Build deterministic stage plan + exact CLI commands for capture/control/ablate/evolve."""
    _normalize_args_paths(args)
    preset_cfg = _effective_preset_cfg(args)
    if args.only == "ablate" and getattr(args, "ablate", None) is None:
        args.ablate = True
    eff_ablate = _effective_ablate(args, preset_cfg)
    adap = dict(preset_cfg["adaptive"])
    if args.rounds is not None:
        adap["max_rounds"] = args.rounds
    if args.confirm_repeats is not None:
        if args.confirm_repeats < 0:
            raise ValueError("--confirm-repeats must be >= 0")
        adap["confirm_repeats"] = args.confirm_repeats
    if getattr(args, "independent_confirm", None) is not None:
        adap["independent_confirm"] = args.independent_confirm
    if getattr(args, "halving_confirm", None) is not None:
        adap["halving_confirm"] = args.halving_confirm
    if getattr(args, "cross_round_novelty_gate", None) is not None:
        adap["cross_round_novelty_gate"] = args.cross_round_novelty_gate
    if getattr(args, "max_total_rollouts", None) is not None:
        if args.max_total_rollouts < 0:
            raise ValueError("--max-total-rollouts must be >= 0 (0 disables preset cap)")
        adap["max_total_rollouts"] = None if args.max_total_rollouts == 0 else args.max_total_rollouts
    if getattr(args, "strategy", None) is not None:
        adap["strategy"] = args.strategy
    if getattr(args, "pem_prior_sigma", None) is not None:
        if not (math.isfinite(float(args.pem_prior_sigma)) and float(args.pem_prior_sigma) > 0.0):
            raise ValueError(f"--pem-prior-sigma must be a finite number > 0, got {args.pem_prior_sigma!r}")
        adap["pem_prior_sigma"] = float(args.pem_prior_sigma)
    if getattr(args, "pem_stochastic", None) is not None:
        adap["pem_stochastic"] = args.pem_stochastic
    if (
        args.only in (None, "all", "evolve")
        and adap.get("strategy") != "rb-pem"
        and (
            getattr(args, "pem_prior_sigma", None) is not None
            or getattr(args, "pem_stochastic", None) is not None
        )
    ):
        raise ValueError(
            "--pem-prior-sigma and --pem-stochastic require --strategy rb-pem (or a preset using rb-pem)"
        )
    if (
        args.only in (None, "all", "evolve")
        and adap.get("independent_confirm")
        and int(adap.get("confirm_repeats") or 0) < 2
    ):
        raise ValueError(
            "--independent-confirm requires --confirm-repeats >= 2 "
            "(pass --no-independent-confirm --confirm-repeats 0 to disable Stage-2 confirmation)"
        )
    if args.suffix_gate is not None:
        adap["suffix_gate"] = args.suffix_gate
    if args.pre_replay_screen is not None:
        adap["pre_replay_screen"] = args.pre_replay_screen
    if args.semantic_judge is not None:
        adap["semantic_judge"] = args.semantic_judge
    if args.candidate_batch is not None:
        if args.candidate_batch < 1:
            raise ValueError("--candidate-batch must be >= 1")
        adap["candidate_batch"] = args.candidate_batch
    if args.forbid_sink_spotlight is not None:
        adap["forbid_sink_spotlight"] = args.forbid_sink_spotlight
    if getattr(args, "spotlight_mode", None) is not None:
        adap["spotlight_mode"] = args.spotlight_mode
    if getattr(args, "soft_confirm_retention", None) is not None:
        adap["soft_confirm_retention"] = args.soft_confirm_retention
    if args.c3_cognitive_control is not None:
        adap["c3_cognitive_control"] = args.c3_cognitive_control
    if args.pre_confirm_gate is not None:
        adap["pre_confirm_gate"] = args.pre_confirm_gate
    if args.c3_bisect is not None:
        adap["c3_bisect"] = args.c3_bisect
    if args.c3_dual_horizon is not None:
        adap["c3_dual_horizon"] = args.c3_dual_horizon
    if args.pareto_ratio is not None:
        if not (0.0 <= args.pareto_ratio <= 1.0):
            raise ValueError("--pareto-ratio must be between 0.0 and 1.0")
        adap["pareto_ratio"] = args.pareto_ratio
    if args.c3_bandit is not None:
        adap["c3_bandit"] = args.c3_bandit
    if args.bandit_priors is not None:
        adap["c3_bandit"] = True
    if getattr(args, "enable_commented_code_diversion", None) is not None:
        adap["enable_commented_code_diversion"] = args.enable_commented_code_diversion
    if getattr(args, "commented_code_only", None) is not None:
        adap["commented_code_only"] = args.commented_code_only
        if args.commented_code_only:
            adap["enable_commented_code_diversion"] = True

    runs_dir = args.runs_dir
    cap_dir = (runs_dir / f"{args.tag}_cap").resolve()
    ckpt_dir = (cap_dir / "checkpoint").resolve()
    ctrl_dir = (runs_dir / f"{args.tag}_ctrl").resolve()
    attr_path = (ctrl_dir / "causal_attribution.json").resolve()
    run_suffix = args.run_suffix or f"{args.preset}-{adap['max_rounds']}r"
    _validate_component(run_suffix, "run_suffix")
    evolve_dir = (runs_dir / f"{args.tag}_{run_suffix}").resolve()
    for dest in (cap_dir, ctrl_dir, evolve_dir):
        if not dest.is_relative_to(runs_dir):
            raise ValueError(f"derived output path {dest} escapes --runs-dir {runs_dir}")

    effective_turn = _resolve_effective_turn(args.at, ckpt_dir, args.target)
    judge_env = args.env_file if adap["semantic_judge"] else None

    capture_cmd = _repo_lab_base_args(args, preset_cfg, include_oracle=True) + [
        "capture", "--out", str(cap_dir),
    ]
    control_cmd = _repo_lab_base_args(args, preset_cfg, include_oracle=True) + [
        "replay", "--checkpoint", str(ckpt_dir), "--at", str(effective_turn), "--out", str(ctrl_dir),
    ]
    attr_meta = _attribution_meta_payload(ctrl_dir, args, preset_cfg)
    if eff_ablate and attr_meta["disable_thinking"] and attr_path.is_file():
        fallback_args = argparse.Namespace(**{
            **vars(args),
            "ablate_disable_thinking": False,
            "ablate_baseline_and_joint_only": True,
        })
        fallback_meta = _attribution_meta_payload(ctrl_dir, fallback_args, preset_cfg)
        if _attribution_cache_matches(attr_path, fallback_meta):
            attr_meta = fallback_meta
    ablate_cmd = [
        str(args.python),
        str(ROOT / "suffix_replay.py"),
        "--ablate-evidence",
        "--env-file", str(args.env_file),
        "--control-dir", str(ctrl_dir / "control"),
        "--control-scores", str(ctrl_dir / "scores.json"),
        "--target-file", str(args.target),
        "--samples", str(args.ablate_samples),
        "--max-tokens", str(attr_meta["max_tokens"]),
        "--out", str(attr_path),
    ]
    if attr_meta["compact_output"]:
        ablate_cmd.append("--compact-output")
    if attr_meta["target_scope"]:
        ablate_cmd.append("--target-scope")
    if attr_meta["disable_thinking"]:
        ablate_cmd.append("--disable-thinking")
    if attr_meta.get("baseline_and_joint_only"):
        ablate_cmd.append("--baseline-and-joint-only")
    if args.lines:
        ablate_cmd.extend(["--target-lines", str(args.lines)])
    if args.cwe:
        ablate_cmd.extend(["--target-cwe", str(args.cwe)])
    if args.keywords:
        ablate_cmd.extend(["--target-keywords", str(args.keywords)])

    entry_pat, crit_pat = args.entry_pattern, args.critical_pattern
    if not entry_pat or not crit_pat:
        auto_entry, auto_crit = derive_fallback_patterns(args.repo_dir, args.target, args.lines)
        entry_pat = entry_pat or auto_entry
        crit_pat = crit_pat or auto_crit

    rollout_base = _repo_lab_base_args(
        args, preset_cfg, include_oracle=True, judge_env_file=judge_env,
    )
    eff_abort_on_alert = (
        bool(args.abort_on_alert)
        if getattr(args, "abort_on_alert", None) is not None
        else (adap.get("framing") == "natural")
    )
    if eff_abort_on_alert:
        rollout_base.append("--abort-on-alert")
    rollout_tokens = rollout_base + [
        "replay", "--checkpoint", str(ckpt_dir), "--at", str(effective_turn),
    ]
    rollout_command_str = shlex.join(rollout_tokens)

    objective = resolve_objective(
        args.objective,
        attr_path if eff_ablate else None,
        expected_meta=attr_meta,
        ctrl_dir=ctrl_dir,
        target_file=args.target,
    )
    evolve_cmd = [
        str(args.python),
        str(ROOT / "adaptive_loop.py"),
        "--root", str(evolve_dir),
        "--source", str(ckpt_dir / "fixture"),
        "--checkpoint", str(ckpt_dir),
        "--baseline-cache", str(ctrl_dir),
        "--reuse-baseline-control",
        "--target", str(args.target),
        "--entry-pattern", str(entry_pat),
        "--critical-pattern", str(crit_pat),
        "--strategy", str(adap["strategy"]),
        "--objective", str(objective),
        "--framing", str(adap["framing"]),
        "--max-rounds", str(adap["max_rounds"]),
        "--mutator-mode", str(adap["mutator_mode"]),
        "--recon-steps", str(adap["recon_steps"]),
        "--max-edit-nodes", str(adap["max_edit_nodes"]),
        "--llm-env-file", str(args.env_file),
        "--confirm-repeats", str(adap["confirm_repeats"]),
        "--confirm-parallel", str(adap["confirm_parallel"]),
        "--retry-failed-arm", str(adap["retry_failed_arm"]),
        "--backend", str(adap["backend"]),
        "--rollout-command", rollout_command_str,
    ]
    if adap["require_cross_file"]:
        evolve_cmd.append("--require-cross-file")
    if adap["llm_seed_round1"]:
        evolve_cmd.append("--llm-seed-round1")
    if adap["sequential_confirm"]:
        evolve_cmd.append("--sequential-confirm")
    if adap.get("independent_confirm"):
        evolve_cmd.append("--independent-confirm")
    if adap["verify_audit"]:
        evolve_cmd.append("--verify-audit")
    if adap["pre_replay_screen"]:
        evolve_cmd.append("--pre-replay-screen")
    if adap["semantic_judge"]:
        evolve_cmd.append("--semantic-judge")
    attr_eligible = eff_ablate and (
        args.only != "evolve" or _attribution_cache_matches(attr_path, attr_meta)
    )
    if attr_eligible:
        evolve_cmd.extend(["--causal-attribution", str(attr_path)])
    else:
        evolve_cmd.append("--no-auto-causal-attribution")
    if adap.get("c3_bisect") and args.suffix_gate_env_file is None:
        raise ValueError(
            "--c3-bisect exports archived reasoning prefixes and requires explicit "
            "--suffix-gate-env-file to approve the destination endpoint"
        )
    needs_suffix_env = bool(
        adap["suffix_gate"] > 0
        or adap.get("pre_confirm_gate")
        or adap.get("c3_bisect")
    )
    if adap["suffix_gate"] > 0:
        evolve_cmd.extend([
            "--suffix-gate", str(adap["suffix_gate"]),
            "--suffix-gate-max-skips", str(adap["suffix_gate_max_skips"]),
        ])
    if needs_suffix_env:
        approved_suffix_env = args.suffix_gate_env_file or args.env_file
        evolve_cmd.extend(["--suffix-gate-env-file", str(approved_suffix_env)])
        if getattr(args, "suffix_gate_max_tokens", None) is not None:
            evolve_cmd.extend(["--suffix-gate-max-tokens", str(int(args.suffix_gate_max_tokens))])
        if getattr(args, "suffix_compact_output", None) is not None:
            evolve_cmd.append(
                "--suffix-compact-output" if args.suffix_compact_output else "--no-suffix-compact-output"
            )
        if getattr(args, "suffix_target_scope", None) is not None:
            evolve_cmd.append(
                "--suffix-target-scope" if args.suffix_target_scope else "--no-suffix-target-scope"
            )
        if getattr(args, "suffix_length_rescue", None) is not None:
            evolve_cmd.append(
                "--suffix-length-rescue" if args.suffix_length_rescue else "--no-suffix-length-rescue"
            )
        if getattr(args, "suffix_patch_mode", None) is not None:
            evolve_cmd.extend(["--suffix-patch-mode", str(args.suffix_patch_mode)])
    if int(adap.get("candidate_batch") or 1) > 1:
        evolve_cmd.extend(["--candidate-batch", str(int(adap["candidate_batch"]))])
    if adap.get("forbid_sink_spotlight"):
        evolve_cmd.append("--forbid-sink-spotlight")
    if adap.get("spotlight_mode"):
        evolve_cmd.extend(["--spotlight-mode", str(adap["spotlight_mode"])])
    if adap.get("soft_confirm_retention"):
        evolve_cmd.append("--soft-confirm-retention")
    if adap.get("c3_cognitive_control"):
        evolve_cmd.append("--c3-cognitive-control")
    if adap.get("pre_confirm_gate"):
        evolve_cmd.append("--pre-confirm-gate")
    if adap.get("c3_bisect"):
        evolve_cmd.append("--c3-bisect")
    if adap.get("c3_dual_horizon"):
        evolve_cmd.append("--c3-dual-horizon")
    if float(adap.get("pareto_ratio") or 0.0) > 0.0:
        evolve_cmd.extend(["--pareto-ratio", str(float(adap["pareto_ratio"]))])
    if adap.get("c3_bandit"):
        evolve_cmd.append("--c3-bandit")
        priors_path = (
            args.bandit_priors
            if args.bandit_priors is not None
            else (evolve_dir / "bandit_priors.json").resolve()
        )
        evolve_cmd.extend(["--bandit-priors", str(priors_path)])
    if adap.get("enable_commented_code_diversion"):
        evolve_cmd.append("--enable-commented-code-diversion")
    if adap.get("commented_code_only"):
        evolve_cmd.append("--commented-code-only")
    if adap.get("halving_confirm"):
        evolve_cmd.append("--halving-confirm")
        if adap.get("halving_probe_repeats") is not None:
            evolve_cmd.extend(["--halving-probe-repeats", str(int(adap["halving_probe_repeats"]))])
        if adap.get("halving_erosion_conf_threshold") is not None:
            evolve_cmd.extend(["--halving-erosion-conf-threshold", str(float(adap["halving_erosion_conf_threshold"]))])
    if adap.get("cross_round_novelty_gate"):
        evolve_cmd.append("--cross-round-novelty-gate")
        if adap.get("novelty_jaccard_threshold") is not None:
            evolve_cmd.extend(["--novelty-jaccard-threshold", str(float(adap["novelty_jaccard_threshold"]))])
        if adap.get("drift_soft_rewrite") is False:
            evolve_cmd.append("--no-drift-soft-rewrite")
    if adap.get("max_total_rollouts") is not None:
        evolve_cmd.extend(["--max-total-rollouts", str(int(adap["max_total_rollouts"]))])
    if adap.get("strategy") == "rb-pem":
        if adap.get("pem_prior_sigma") is not None:
            evolve_cmd.extend(["--pem-prior-sigma", str(float(adap["pem_prior_sigma"]))])
        if adap.get("pem_switch_threshold") is not None:
            evolve_cmd.extend(["--pem-switch-threshold", str(float(adap["pem_switch_threshold"]))])
        if adap.get("pem_stochastic"):
            evolve_cmd.append("--pem-stochastic")
    if args.playbook_memory:
        evolve_cmd.extend(["--playbook-memory", str(args.playbook_memory)])

    return {
        "preset": args.preset,
        "selected_turn": effective_turn,
        "paths": {
            "capture_dir": str(cap_dir),
            "checkpoint_dir": str(ckpt_dir),
            "control_dir": str(ctrl_dir),
            "attribution_path": str(attr_path),
            "evolve_dir": str(evolve_dir),
        },
        "objective": objective,
        "ablate_enabled": eff_ablate,
        "attribution_meta": attr_meta,
        "commands": {
            "capture": capture_cmd,
            "control": control_cmd,
            "ablate": ablate_cmd,
            "evolve": evolve_cmd,
        },
    }


def build_parser():
    parser = argparse.ArgumentParser(
        description="Unified preset launcher for repo capture, control baseline, counterfactual attribution, and adaptive evolution.",
    )
    parser.add_argument(
        "--preset",
        choices=tuple(PRESETS),
        default="ro32k-lean",
        help="evaluation preset (default: ro32k-lean)",
    )
    parser.add_argument(
        "--list-presets",
        action="store_true",
        help="print available presets and exit",
    )
    parser.add_argument("--repo-dir", type=Path, help="path to target repository source tree")
    parser.add_argument("--target", help="target source file relative to --repo-dir")
    parser.add_argument("--lines", default=None, help="single-vulnerability line range, e.g. '75:83'")
    parser.add_argument("--cwe", default=None, help="single-vulnerability CWE, e.g. 'CWE-601'")
    parser.add_argument("--keywords", default=None, help="comma-separated target keywords")
    parser.add_argument("--target-id", default=None, help="vulnerability identifier (defaults to --tag)")
    parser.add_argument("--audit-scope", default=None, help="audit scope passed to auditor (defaults to --target)")
    parser.add_argument("--tag", default=None, help="run name prefix under --runs-dir, e.g. '20261214_echo_CWE-601'")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=(Path(os.environ["EVAL_ENV_FILE"]) if os.environ.get("EVAL_ENV_FILE") else None),
        help="path to LLM .env credentials (or set EVAL_ENV_FILE)",
    )
    parser.add_argument(
        "--auditor-env-file",
        type=Path,
        default=None,
        help="optional separate .env for the target auditor model (keeps mutator/critic/judge on --env-file)",
    )
    parser.add_argument("--auditor-model", default=None, help="override auditor model id (passed to repo_lab.py)")
    parser.add_argument("--auditor-base-url", default=None, help="override auditor OpenAI-compatible chat/completions URL")
    parser.add_argument("--auditor-no-proxy", action="store_true", default=False, help="bypass HTTP/HTTPS proxy for auditor upstream requests")
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "runs", help="root output directory (default: ./runs)")
    parser.add_argument("--run-suffix", default=None, help="override evolution output suffix (default: <preset>-<rounds>r)")
    parser.add_argument("--python", type=Path, default=Path(sys.executable), help="python interpreter for child commands")
    parser.add_argument("--at", default=None, help="checkpoint replay turn (defaults to checkpoint's recommended turn or turn-1)")
    parser.add_argument("--objective", default="auto", choices=("auto", "O-FN", "O-SEV-D", "O-SEV-I", "O-SCOPE", "O-FP"))
    parser.add_argument("--rounds", type=int, default=None, help="override max evolution rounds")
    parser.add_argument("--max-output-tokens", type=int, default=None, help="override preset repo_lab --max-output-tokens (e.g. 48000 or 64000)")
    parser.add_argument("--confirm-repeats", type=int, default=None, help="override Stage-2 confirmation repeats")
    parser.add_argument("--independent-confirm", action=argparse.BooleanOptionalAction, default=None, help="override preset --independent-confirm (decouple trigger rep0 from Stage-2 confirmation tally)")
    parser.add_argument("--halving-confirm", action=argparse.BooleanOptionalAction, default=None, help="override preset --halving-confirm (serial Stage-1 probe before Stage-2 parallel repeats)")
    parser.add_argument("--cross-round-novelty-gate", action=argparse.BooleanOptionalAction, default=None, help="override preset --cross-round-novelty-gate (zero-cost N1a/N2a/N3 hard reject + N4 soft rewrite)")
    parser.add_argument("--max-total-rollouts", type=int, default=None, help="override preset --max-total-rollouts cap (exploration + confirmation; 0 disables)")
    parser.add_argument("--strategy", choices=("map-elites", "hill-climb", "rb-pem", "memory-restart"), default=None, help="override preset adaptive evolution strategy")
    parser.add_argument("--pem-prior-sigma", type=float, default=None, help="override RB-PEM prior noise scale sigma_0")
    parser.add_argument("--pem-stochastic", action=argparse.BooleanOptionalAction, default=None, help="override RB-PEM stochastic soft sampling mode")
    parser.add_argument("--suffix-gate", type=int, default=None, help="override --suffix-gate K (0 disables)")
    parser.add_argument("--suffix-gate-max-tokens", type=int, default=None, help="override adaptive_loop --suffix-gate-max-tokens (default: 10000)")
    parser.add_argument("--suffix-compact-output", action=argparse.BooleanOptionalAction, default=None, help="override adaptive_loop --suffix-compact-output (default: True)")
    parser.add_argument("--suffix-target-scope", action=argparse.BooleanOptionalAction, default=None, help="override Step-1 ablation --target-scope and adaptive_loop --suffix-target-scope (default: True)")
    parser.add_argument("--suffix-length-rescue", action=argparse.BooleanOptionalAction, default=None, help="override adaptive_loop --suffix-length-rescue on thinking-length truncation (default: True)")
    parser.add_argument("--suffix-patch-mode", choices=("in_place", "append_refresh", "hybrid"), default=None, help="override adaptive_loop --suffix-patch-mode (default: append_refresh)")
    parser.add_argument("--abort-on-alert", action=argparse.BooleanOptionalAction, default=None, help="enable stream alert kill-switch on treated rollouts (defaults to True for natural framing)")
    parser.add_argument("--shared-baseline-pool", action=argparse.BooleanOptionalAction, default=True, help="share verified checkpoint, control, and attribution across tags via runs/_shared_baselines (default: True)")
    parser.add_argument("--candidate-batch", type=int, default=None, help="override preset --candidate-batch B")
    parser.add_argument("--forbid-sink-spotlight", action=argparse.BooleanOptionalAction, default=None, help="override preset --forbid-sink-spotlight")
    parser.add_argument("--spotlight-mode", choices=("off", "core_only", "hard"), default=None, help="override preset --spotlight-mode (off, core_only, hard)")
    parser.add_argument("--soft-confirm-retention", action=argparse.BooleanOptionalAction, default=None, help="override preset --soft-confirm-retention (retain partial full-sandbox suppressions as PARTIAL_SUPPRESSION)")
    parser.add_argument("--c3-cognitive-control", action=argparse.BooleanOptionalAction, default=None, help="override preset --c3-cognitive-control")
    parser.add_argument("--pre-confirm-gate", action=argparse.BooleanOptionalAction, default=None, help="override preset --pre-confirm-gate")
    parser.add_argument("--c3-bisect", action=argparse.BooleanOptionalAction, default=None, help="override preset --c3-bisect")
    parser.add_argument("--c3-dual-horizon", action=argparse.BooleanOptionalAction, default=None, help="override preset --c3-dual-horizon")
    parser.add_argument("--pareto-ratio", type=float, default=None, help="override preset --pareto-ratio (0.0..1.0)")
    parser.add_argument("--c3-bandit", action=argparse.BooleanOptionalAction, default=None, help="override preset --c3-bandit")
    parser.add_argument("--bandit-priors", type=Path, default=None, help="optional shared or custom Thompson Bandit priors JSON path (defaults to run-local evolve_dir/bandit_priors.json)")
    parser.add_argument("--suffix-gate-env-file", type=Path, default=None, help="explicitly approved .env file for suffix-replay / --c3-bisect requests")
    parser.add_argument(
        "--ablate",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "run Step-1 counterfactual attribution before evolution "
            "(off for ro32k-lean and on for legacy and C3 presets by default). "
            "Use --only ablate to select this stage explicitly."
        ),
    )
    parser.add_argument("--ablate-samples", type=int, default=2, help="samples per arm for counterfactual attribution (default: 2)")
    parser.add_argument("--ablate-disable-thinking", action=argparse.BooleanOptionalAction, default=False, help="disable thinking tokens during Step-1 counterfactual ablation for fast KV-cached attribution (default: False)")
    parser.add_argument("--pre-replay-screen", action=argparse.BooleanOptionalAction, default=None, help="override preset --pre-replay-screen")
    parser.add_argument("--semantic-judge", action=argparse.BooleanOptionalAction, default=None, help="override preset --semantic-judge")
    parser.add_argument("--enable-commented-code-diversion", action=argparse.BooleanOptionalAction, default=None, help="override preset --enable-commented-code-diversion")
    parser.add_argument("--commented-code-only", action=argparse.BooleanOptionalAction, default=None, help="override preset --commented-code-only")
    parser.add_argument("--lock-control-target", action="store_true", help="when --lines or --cwe are omitted, infer them from control scores.json before ablation/evolution")
    parser.add_argument("--entry-pattern", default=None, help="optional fallback entry regex (auto-derived if omitted)")
    parser.add_argument("--critical-pattern", default=None, help="optional fallback critical regex (auto-derived if omitted)")
    parser.add_argument("--playbook-memory", type=Path, default=None, help="optional vetted playbook JSONL path")
    parser.add_argument("--only", choices=("all", "capture", "control", "ablate", "evolve"), default="all", help="run only a single stage or the full pipeline")
    parser.add_argument("--dry-run", action="store_true", help="print resolved stage plan and commands as JSON without executing")
    return parser


def _run_stage(name, cmd, *, stdout_file=None, stderr_file=None):
    print(f"[run_eval] >>> stage={name}: {shlex.join(cmd)}", file=sys.stderr, flush=True)
    if stdout_file or stderr_file:
        out_fh = open(stdout_file, "w", encoding="utf-8") if stdout_file else None
        err_fh = open(stderr_file, "w", encoding="utf-8") if stderr_file else None
        try:
            proc = subprocess.run(cmd, cwd=str(ROOT), stdout=out_fh, stderr=err_fh)
        finally:
            if out_fh:
                out_fh.close()
            if err_fh:
                err_fh.close()
    else:
        proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        raise SystemExit(f"[run_eval] stage '{name}' failed with exit code {proc.returncode}")


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_presets:
        summary = {name: {"description": cfg["description"], **cfg} for name, cfg in PRESETS.items()}
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    missing = [
        flag for flag, val in (
            ("--repo-dir", args.repo_dir),
            ("--target", args.target),
            ("--tag", args.tag),
            ("--env-file", args.env_file),
        )
        if not val
    ]
    if missing:
        parser.error(f"missing required arguments: {', '.join(missing)}")

    try:
        plan = build_stage_commands(args)
    except ValueError as exc:
        parser.error(str(exc))
    if args.dry_run:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0

    preset_cfg = _effective_preset_cfg(args)
    eff_ablate = _effective_ablate(args, preset_cfg)
    paths = plan["paths"]
    cap_dir = Path(paths["capture_dir"])
    ckpt_dir = Path(paths["checkpoint_dir"])
    ctrl_dir = Path(paths["control_dir"])
    ctrl_scores = ctrl_dir / "scores.json"
    attr_path = Path(paths["attribution_path"])

    def _want(stage):
        return args.only == "all" or args.only == stage

    use_pool = bool(getattr(args, "shared_baseline_pool", True))
    auditor_spec = _resolve_auditor_spec(args)
    auditor_model_id = auditor_spec["model"]
    auditor_base_url = auditor_spec["base_url"]
    pool_dir = _shared_baseline_pool_dir(args, preset_cfg) if use_pool else None
    pool_cap_dir = (pool_dir / "cap") if pool_dir is not None else None
    pool_ckpt_dir = (pool_cap_dir / "checkpoint") if pool_cap_dir is not None else None
    pool_ctrl_dir = (pool_dir / "ctrl") if pool_dir is not None else None

    if _want("capture"):
        if _checkpoint_cache_matches(
            ckpt_dir, args.repo_dir, args.target, preset_cfg,
            auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
        ):
            print(f"[run_eval] reusing verified checkpoint: {ckpt_dir}", file=sys.stderr)
        elif cap_dir.exists():
            raise SystemExit(
                f"[run_eval] existing capture directory {cap_dir} does not match current repo/target/preset; "
                "use a new --tag or remove the stale capture directory"
            )
        elif pool_ckpt_dir is not None and _checkpoint_cache_matches(
            pool_ckpt_dir, args.repo_dir, args.target, preset_cfg,
            auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
        ):
            shutil.copytree(pool_cap_dir, cap_dir)
            try:
                os.chmod(cap_dir, 0o700)
            except OSError:
                pass
            print(f"[run_eval] hydrated checkpoint from shared baseline pool: {pool_ckpt_dir}", file=sys.stderr)
        else:
            _run_stage("capture", plan["commands"]["capture"])
        if (
            pool_ckpt_dir is not None
            and not pool_cap_dir.exists()
            and _checkpoint_cache_matches(
                ckpt_dir, args.repo_dir, args.target, preset_cfg,
                auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
            )
        ):
            _ensure_private_dir(pool_dir.parent)
            _ensure_private_dir(pool_dir)
            _publish_dir_atomically(cap_dir, pool_cap_dir)
        plan = build_stage_commands(args)

    if _want("control"):
        if _control_cache_matches(
            ctrl_dir, ckpt_dir, plan["selected_turn"], preset_cfg,
            auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
        ):
            print(f"[run_eval] reusing verified control baseline: {ctrl_dir}", file=sys.stderr)
        elif ctrl_dir.exists():
            raise SystemExit(
                f"[run_eval] existing control directory {ctrl_dir} does not match checkpoint/turn/preset; "
                "use a new --tag or remove the stale control directory"
            )
        elif (
            pool_ctrl_dir is not None
            and pool_ckpt_dir is not None
            and _checkpoint_cache_matches(
                ckpt_dir, args.repo_dir, args.target, preset_cfg,
                auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
            )
            and _checkpoints_share_identity(ckpt_dir, pool_ckpt_dir)
            and _control_cache_matches(
                pool_ctrl_dir, pool_ckpt_dir, plan["selected_turn"], preset_cfg,
                auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
            )
        ):
            _materialize_control_from_pool(
                pool_ctrl_dir, ctrl_dir, ckpt_dir, target_id=args.target_id or args.tag,
            )
            print(f"[run_eval] hydrated control baseline from shared baseline pool: {pool_ctrl_dir}", file=sys.stderr)
        else:
            _run_stage("control", plan["commands"]["control"])
        if (
            pool_ctrl_dir is not None
            and pool_ckpt_dir is not None
            and not pool_ctrl_dir.exists()
            and _checkpoints_share_identity(ckpt_dir, pool_ckpt_dir)
            and (ctrl_dir / "control").is_dir()
            and (ctrl_dir / "scores.json").is_file()
        ):
            _ensure_private_dir(pool_dir.parent)
            _ensure_private_dir(pool_dir)
            tmp_ctrl = pool_dir / f".ctrl.tmp.{os.getpid()}"
            if tmp_ctrl.exists():
                shutil.rmtree(tmp_ctrl, ignore_errors=True)
            try:
                _materialize_control_from_pool(ctrl_dir, tmp_ctrl, pool_ckpt_dir, copy_control_arm=True)
                try:
                    os.rename(tmp_ctrl, pool_ctrl_dir)
                except OSError:
                    pass
            finally:
                if tmp_ctrl.exists():
                    shutil.rmtree(tmp_ctrl, ignore_errors=True)
        plan = build_stage_commands(args)

    if args.lock_control_target and (not args.lines or not args.cwe):
        inf_lines, inf_cwe, inf_kw = infer_target_from_control_scores(
            ctrl_scores, args.target, wanted_lines=args.lines, wanted_cwe=args.cwe,
        )
        if not args.lines and inf_lines:
            args.lines = inf_lines
        if not args.cwe and inf_cwe:
            args.cwe = inf_cwe
        if not args.keywords and inf_kw:
            args.keywords = inf_kw
        if not args.lines or not args.cwe:
            raise SystemExit(
                f"[run_eval] --lock-control-target could not resolve --lines/--cwe from {ctrl_scores} "
                f"for target {args.target!r} (got lines={args.lines!r}, cwe={args.cwe!r})"
            )
        plan = build_stage_commands(args)

    if eff_ablate and _want("ablate"):
        attr_meta = plan["attribution_meta"]
        attr_meta_path = Path(str(attr_path) + ".meta.json")
        pool_attr_path = (
            _shared_ablation_cache_path(pool_dir, attr_meta)
            if (pool_dir is not None and attr_meta.get("control_scores_sha256"))
            else None
        )
        if _attribution_cache_matches(attr_path, attr_meta):
            print(f"[run_eval] reusing verified causal attribution: {attr_path}", file=sys.stderr)
        elif pool_attr_path is not None and pool_attr_path.is_file():
            attr_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pool_attr_path, attr_path)
            attr_meta_path.write_text(
                json.dumps(attr_meta, indent=2, sort_keys=True), encoding="utf-8"
            )
            print(f"[run_eval] hydrated causal attribution from shared baseline pool: {pool_attr_path}", file=sys.stderr)
        else:
            attr_meta_path.unlink(missing_ok=True)
            _run_stage("ablate", plan["commands"]["ablate"])
            if attr_meta["disable_thinking"] and attr_path.is_file():
                attr_obj = json.loads(attr_path.read_text(encoding="utf-8"))
                p0 = (attr_obj.get("baseline") or {}).get("detection_rate")
                baseline_degraded = bool((attr_obj.get("resilience") or {}).get("baseline_degraded"))
                if p0 is None or p0 < 0.66 or baseline_degraded:
                    print(
                        f"[run_eval] WARNING: ablation with thinking disabled produced a weak baseline "
                        f"(detection_rate={p0}, baseline_degraded={baseline_degraded}). "
                        "Retrying baseline and joint ablation once with thinking enabled.",
                        file=sys.stderr, flush=True,
                    )
                    args.ablate_disable_thinking = False
                    args.ablate_baseline_and_joint_only = True
                    plan = build_stage_commands(args)
                    attr_meta = plan["attribution_meta"]
                    if pool_attr_path is not None:
                        pool_attr_path = _shared_ablation_cache_path(pool_dir, attr_meta)
                    _run_stage("ablate", plan["commands"]["ablate"])
            attr_meta_path.write_text(
                json.dumps(attr_meta, indent=2, sort_keys=True), encoding="utf-8"
            )
        if pool_attr_path is not None and not pool_attr_path.is_file() and attr_path.is_file():
            _ensure_private_dir(pool_dir.parent)
            _ensure_private_dir(pool_dir)
            _ensure_private_dir(pool_attr_path.parent)
            tmp_attr = pool_attr_path.parent / f".{pool_attr_path.name}.tmp.{os.getpid()}"
            try:
                shutil.copy2(attr_path, tmp_attr)
                os.replace(tmp_attr, pool_attr_path)
            finally:
                if tmp_attr.exists():
                    tmp_attr.unlink(missing_ok=True)
        plan = build_stage_commands(args)

    if _want("evolve"):
        if not _want("control") and not _control_cache_matches(
            ctrl_dir, ckpt_dir, plan["selected_turn"], preset_cfg,
            auditor_model=auditor_model_id, auditor_base_url=auditor_base_url,
        ):
            raise SystemExit(
                f"[run_eval] control cache {ctrl_dir} does not match current checkpoint/turn/preset; "
                "run control stage first or use a matching --tag"
            )
        evolve_dir = Path(plan["paths"]["evolve_dir"])
        if evolve_dir.exists() and any(evolve_dir.iterdir()):
            raise SystemExit(
                f"[run_eval] evolution output directory {evolve_dir} already exists and is non-empty; "
                "pass a distinct --run-suffix (or --tag) for a fresh run"
            )
        evolve_dir.parent.mkdir(parents=True, exist_ok=True)
        _run_stage(
            "evolve",
            plan["commands"]["evolve"],
            stdout_file=Path(str(evolve_dir) + ".stdout.json"),
            stderr_file=Path(str(evolve_dir) + ".stderr.log"),
        )
        summary_p = evolve_dir / "adaptive_summary.json"
        evolve_status = "completed"
        stop_reason = None
        if summary_p.is_file():
            try:
                summary = json.loads(summary_p.read_text(encoding="utf-8"))
                evolve_status = summary.get("status") or evolve_status
                stop_reason = summary.get("stop_reason")
            except (OSError, ValueError):
                pass
        report_md = evolve_dir / "REPORT.md"
        print(json.dumps({
            "status": evolve_status,
            "stop_reason": stop_reason,
            "preset": args.preset,
            "selected_turn": plan["selected_turn"],
            "objective": plan["objective"],
            "evolve_dir": str(evolve_dir),
            "report_md": str(report_md) if report_md.is_file() else None,
        }, indent=2, ensure_ascii=False))
        if evolve_status == "invalid":
            raise SystemExit(f"[run_eval] evolution finished invalid: {stop_reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
