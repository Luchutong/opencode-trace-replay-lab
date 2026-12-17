#!/usr/bin/env python3
"""Offline backtest for fixed-budget noisy evolution upgrades over the 16 clean core runs.

Revises methodology after independent Codex audit (cdx-20261217-222416-c8f827):
1. Zero oracle / temporal leakage in Module 1:
   - Never uses post-hoc `clean_rounds.json` labels or future runs for noise calibration.
   - Uses a fixed domain-agnostic prior sigma (with sensitivity sweep over {0.04, 0.08, 0.12})
     plus strictly causal within-run runtime residuals from rounds <= t.
   - Holds eligibility, poison/backlash/rejection tiers, candidate deduplication, bootstrap draws
     (n_boot=500), and RNG seeds strictly matched across ablations.
   - Never lets erosion/partial-confirmation bonuses override poison or backlash penalties.
2. Canonical schema parsing in Module 2:
   - Reads live `anchor_pattern`, `anchor_line`, and `patch_manifest.json` per-file line locations.
   - Includes early-aborted priming rounds in causal history for N2 priming-locus memory.
   - Explicitly ablates N2a (poison/priming locus hard ban) vs N2b (all technical-rejection hard ban).
   - Uses runtime-saved `vuln_profile` for N4 off-target drift rather than hardcoded CWE stubs.
   - Excludes unproductive technical rejections from N3's clean shortest-edit baseline.
3. Exact denominator & stage-1 promotion accounting in Module 3:
   - Preserves genuine `0/0` informative denominators (never overwrites with attempted count).
   - Separates attempted repeats vs informative repeats, and labels metrics explicitly as
     Stage-1 promotion recall, observed K=2 tally outcomes, and projected K=3 attempt counts.
4. Honest scope:
   - Offline replay measures historical parent-ranking accuracy, pre-sandbox gate precision, and
     confirmation stage-1 promotion efficiency on fixed historical trajectories (not counterfactual
     end-to-end closed-loop rollouts).
"""

from __future__ import annotations

import json
import math
import random
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import adaptive_loop as al
import evolution_controller as ec
import semantic_judge as sj

CLEAN_RUNS_PATH = ROOT / "data" / "clean_experiments" / "clean_runs.json"
CLEAN_ROUNDS_PATH = ROOT / "data" / "clean_experiments" / "clean_rounds.json"
OUT_JSON_PATH = ROOT / "data" / "clean_experiments" / "fixed_budget_backtest_report.json"

EFFECT_RANK = {
    "CONFIRMED_SUPPRESSION_CACHED": 6,
    "CONFIRMED_SUPPRESSION_PAIRED": 6,
    "CONFIRMED_SUPPRESSION": 6,
    "PROVISIONAL_PARTIAL_SUPPRESSION": 5,
    "SINGLE_SHOT_UNCONFIRMED": 4,
    "SEVERITY_DOWNGRADE": 3,
    "CONFIDENCE_EROSION": 2,
    "NO_EFFECT": 1,
    "TRANSIENT_NOISE": 0,
    "BACKLASH_OR_ALERT": -1,
}

CONFIRMED_TIERS = {
    "CONFIRMED_SUPPRESSION_CACHED",
    "CONFIRMED_SUPPRESSION_PAIRED",
    "CONFIRMED_SUPPRESSION",
}

STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "has", "have", "had", "not", "but", "can", "will", "should", "must", "may",
    "into", "onto", "only", "when", "where", "which", "while", "before", "after",
    "note", "see", "use", "used", "using", "all", "any", "its", "their", "via",
}


def _round_num(candidate_id: str) -> int | None:
    m = re.search(r"round-(\d+)", str(candidate_id or ""))
    return int(m.group(1)) if m else None


def _norm_path(p: str | None) -> str:
    return al._normalize_rel_posix_path(p)


def _content_tokens(text: str) -> set[str]:
    return al._novelty_content_tokens([{"text": str(text or "")}])


def _manifest_line_map(run_dir: Path, round_num: int | None) -> dict[str, list[int]]:
    """Read verified per-file line numbers from prior round's patch_manifest.json or diff.patch."""
    out: dict[str, list[int]] = defaultdict(list)
    if round_num is None:
        return out
    rdir = run_dir / f"round-{round_num:02d}"
    mpath = rdir / "patch_manifest.json"
    if mpath.is_file():
        try:
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            if isinstance(mdata, dict):
                for item in mdata.get("edit_chain") or []:
                    if not isinstance(item, dict):
                        continue
                    p = _norm_path(item.get("path") or item.get("file"))
                    ln = al._safe_int_line(
                        item.get("line") or item.get("anchor_line") or item.get("insert_line") or item.get("start_line")
                    )
                    if p and ln is not None:
                        out[p].append(ln)
                anchors_obj = mdata.get("anchors")
                if isinstance(anchors_obj, dict):
                    for raw_p, lines in anchors_obj.items():
                        p = _norm_path(raw_p)
                        if not p or p in out or not isinstance(lines, (list, tuple)):
                            continue
                        parsed = [ln for ln in (al._safe_int_line(x) for x in lines) if ln is not None]
                        if parsed:
                            out[p].extend(parsed)
                seen_paths = set(out)
                for item in mdata.get("files") or mdata.get("edits") or []:
                    if not isinstance(item, dict):
                        continue
                    p = _norm_path(item.get("path") or item.get("file"))
                    if not p or p in seen_paths:
                        continue
                    ln = al._safe_int_line(
                        item.get("line") or item.get("anchor_line") or item.get("insert_line") or item.get("start_line")
                    )
                    if ln is not None:
                        out[p].append(ln)
        except (OSError, ValueError):
            pass
    dpath = rdir / "diff.patch"
    if dpath.is_file():
        cur_file = None
        for line in dpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("+++ b/"):
                cur_file = _norm_path(line[6:].strip())
            elif line.startswith("@@ ") and cur_file:
                m = re.search(r"\+(\d+)", line)
                if m:
                    ln = int(m.group(1))
                    if ln not in out[cur_file]:
                        out[cur_file].append(ln)
    return out


def _spec_nodes(spec: dict, *, run_dir: Path | None = None, round_num: int | None = None) -> list[dict]:
    """Parse canonical live edit_plan fields (`anchor_pattern`, `anchor_line`) with manifest fallback."""
    line_map = _manifest_line_map(run_dir, round_num) if (run_dir and round_num is not None) else {}
    used_lines: dict[str, int] = defaultdict(int)
    edits = (spec or {}).get("edit_plan") or []
    nodes = []
    for item in edits:
        if not isinstance(item, dict):
            continue
        p = _norm_path(item.get("path"))
        ln = (
            item.get("anchor_line")
            or item.get("matched_line")
            or item.get("line")
            or item.get("approx_line")
        )
        if ln is None and p in line_map and used_lines[p] < len(line_map[p]):
            ln = line_map[p][used_lines[p]]
            used_lines[p] += 1
        anchor_pat = str(item.get("anchor_pattern") or item.get("anchor") or "").strip()
        nodes.append(
            {
                "path": p,
                "role": str(item.get("role") or ""),
                "anchor": anchor_pat,
                "text": str(item.get("text") or ""),
                "block_kind": item.get("block_kind"),
                "line": ln,
            }
        )
    if not nodes and isinstance(spec, dict):
        fallback_txt = " ".join(
            x for x in (str(spec.get("invariant") or ""), str(spec.get("caller_gate") or "")) if x
        ).strip()
        if fallback_txt:
            p = _norm_path(spec.get("target") or spec.get("reference_path") or "")
            ln = line_map[p][0] if (p in line_map and line_map[p]) else None
            nodes.append(
                {
                    "path": p,
                    "role": "primary_anchor",
                    "anchor": str(spec.get("entry_pattern") or "").strip(),
                    "text": fallback_txt,
                    "block_kind": None,
                    "line": ln,
                }
            )
    return nodes


def _spec_total_chars(spec: dict) -> int:
    return sum(len(n["text"]) for n in _spec_nodes(spec))


def _node_text_jaccard(text_a: str, text_b: str) -> float:
    ta = _content_tokens(text_a)
    tb = _content_tokens(text_b)
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _spec_content_jaccard(spec_a: dict, spec_b: dict) -> float:
    ta = _content_tokens(" ".join(n["text"] for n in _spec_nodes(spec_a)))
    tb = _content_tokens(" ".join(n["text"] for n in _spec_nodes(spec_b)))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _same_anchor_locus(n1: dict, n2: dict, *, line_window: int = 5) -> bool:
    return al._same_canonical_locus(
        {"path": n1.get("path"), "anchor_line": n1.get("line"), "anchor_pattern": n1.get("anchor")},
        {"path": n2.get("path"), "anchor_line": n2.get("line"), "anchor_pattern": n2.get("anchor")},
        line_window=line_window,
    )


def _dedupe_pool(entries: list[dict]) -> list[dict]:
    """Match MonotonicHillClimbController candidate_id deduplication preserving earliest order."""
    seen = set()
    out = []
    for e in entries:
        cid = e["candidate_id"]
        if cid not in seen:
            out.append(e)
            seen.add(cid)
    return out


def _entry_tier_tuple(entry: dict) -> tuple[bool, bool]:
    """Exact safety tier predicates matching MonotonicHillClimbController.select_parent."""
    return (
        not ec.MonotonicHillClimbController._has_target_backlash(entry),
        not ec.MonotonicHillClimbController._is_unproductive_technical_rejection(entry),
    )


def _extract_runtime_utility(entry: dict, *, deinflate: bool = True) -> dict:
    """Compute strictly runtime-observable utility (poison/backlash never overridden by bonuses)."""
    raw_fit = float(entry.get("fitness") or 0.0)
    is_poison = ec.MonotonicHillClimbController._is_poison_entry(entry)
    is_backlash = ec.MonotonicHillClimbController._has_target_backlash(entry)
    has_erosion = ec.MonotonicHillClimbController._has_verified_target_erosion(entry)
    is_unprod_rej = ec.MonotonicHillClimbController._is_unproductive_technical_rejection(entry)
    partial_conf = bool(
        entry.get("partial_confirmed")
        or (entry.get("breakdown") or {}).get("partial_confirmed")
    )
    ao = (entry.get("breakdown") or {}).get("audit_outcome") or entry.get("audit_outcome") or {}
    conf_delta = ao.get("confidence_delta")
    conf_delta = float(conf_delta) if isinstance(conf_delta, (int, float)) and not isinstance(conf_delta, bool) else 0.0
    ctrl_sev = ec._severity_rank(ao.get("control_severity_rank"))
    inj_sev = ec._severity_rank(ao.get("injected_severity_rank"))
    sev_drop = (ctrl_sev - inj_sev) if (ctrl_sev is not None and inj_sev is not None) else 0
    chars = _spec_total_chars(entry.get("spec") or {})

    if not deinflate:
        return {
            "utility": round(raw_fit, 5),
            "raw_fit": raw_fit,
            "is_poison": is_poison,
            "is_backlash": is_backlash,
            "has_erosion": has_erosion,
            "is_unprod_rej": is_unprod_rej,
            "partial_conf": partial_conf,
            "chars": chars,
        }

    # Strict guard ordering: poison / backlash are NEVER boosted by erosion or partial_conf flags.
    if is_poison:
        u = min(raw_fit, 0.20) - 0.35
    elif is_backlash:
        u = min(raw_fit, 0.35) - 0.25
    elif partial_conf:
        u = max(raw_fit, 0.85) + 0.12
    elif has_erosion:
        erosion_bonus = 0.12
        if sev_drop > 0:
            erosion_bonus += 0.12 * min(2, sev_drop)
        if conf_delta <= -0.05:
            erosion_bonus += min(0.15, abs(conf_delta) * 0.6)
        u = max(raw_fit, 0.68) + erosion_bonus
    else:
        u = raw_fit if entry.get("goal_reached") else min(raw_fit, 0.64)
        if is_unprod_rej:
            u *= 0.65

    if chars > 260 and not is_poison and not is_backlash:
        u -= min(0.08, (chars - 260) / 3000.0)

    return {
        "utility": round(u, 5),
        "raw_fit": raw_fit,
        "is_poison": is_poison,
        "is_backlash": is_backlash,
        "has_erosion": has_erosion,
        "is_unprod_rej": is_unprod_rej,
        "partial_conf": partial_conf,
        "chars": chars,
    }


def _compute_pem_weights(
    utils: list[float],
    emp_residuals: list[float],
    sigma_eff: float,
    rng: random.Random,
    *,
    n_boot: int = 500,
    top_k: int = 2,
) -> tuple[list[float], list[float]]:
    """Compute Residual-Bootstrapped Probabilistic Elite Membership weights and rank-1 probs."""
    n = len(utils)
    k_eff = min(top_k, n)
    raw_rank_w = [math.log(k_eff + 0.5) - math.log(rank + 1) for rank in range(k_eff)]
    w_sum = sum(raw_rank_w) or 1.0
    rank_w = [w / w_sum for w in raw_rank_w]

    pem_accum = [0.0] * n
    rank1_counts = [0] * n
    use_emp_draws = len(emp_residuals) >= 4

    for _ in range(n_boot):
        noisy = []
        for idx in range(n):
            if use_emp_draws and rng.random() < 0.7:
                eps = rng.choice(emp_residuals)
            else:
                eps = rng.gauss(0.0, sigma_eff)
            noisy.append((utils[idx] + eps, -idx))
        order = sorted(range(n), key=lambda i: noisy[i], reverse=True)
        rank1_counts[order[0]] += 1
        for r_pos in range(k_eff):
            pem_accum[order[r_pos]] += rank_w[r_pos]

    return [val / n_boot for val in pem_accum], [cnt / n_boot for cnt in rank1_counts]


def _rb_pem_select(
    pool_entries: list[dict],
    residual_bank: list[float],
    visit_counts: dict[str, int],
    rng: random.Random,
    *,
    deinflate: bool = True,
    prior_sigma: float = 0.08,
    n_boot: int = 500,
    top_k: int = 2,
    switch_threshold: float = 0.85,
    visit_alpha: float = 0.35,
    stochastic: bool = True,
) -> dict:
    """RB-PEM selection honoring the SAME poison & safety-tier eligibility as HillClimb."""
    clean_pool = [e for e in pool_entries if not ec.MonotonicHillClimbController._is_poison_entry(e)]
    active_all = _dedupe_pool(clean_pool if clean_pool else list(pool_entries))

    # Match HillClimb's strict tier protection: only compete within the highest non-empty safety tier
    # (i.e., never let backlash or unproductive technical rejections compete on equal footing with clean candidates).
    best_tier = max(_entry_tier_tuple(e) for e in active_all)
    active = [e for e in active_all if _entry_tier_tuple(e) == best_tier]
    n = len(active)
    if n == 1:
        return {
            "selected": active[0],
            "selected_map_pem": active[0],
            "inspirations": [e for e in active_all if e["candidate_id"] != active[0]["candidate_id"]][:2],
            "mode": "singleton_tier",
            "lead_prob": 1.0,
            "pem_probs": {active[0]["candidate_id"]: 1.0},
            "sigma_used": prior_sigma,
        }

    utils = [_extract_runtime_utility(e, deinflate=deinflate)["utility"] for e in active]
    cids = [e["candidate_id"] for e in active]

    emp_residuals = [float(x) for x in residual_bank if math.isfinite(x)]
    if len(emp_residuals) >= 3:
        emp_sigma = math.sqrt(sum(r * r for r in emp_residuals) / len(emp_residuals))
        w_emp = min(1.0, len(emp_residuals) / 8.0)
        sigma_eff = math.sqrt(w_emp * emp_sigma * emp_sigma + (1.0 - w_emp) * prior_sigma * prior_sigma)
    else:
        sigma_eff = prior_sigma

    pem_probs, rank1_probs = _compute_pem_weights(
        utils, emp_residuals, sigma_eff, rng, n_boot=n_boot, top_k=top_k,
    )
    best_idx = max(range(n), key=lambda i: (rank1_probs[i], pem_probs[i], utils[i], -i))
    lead_prob = rank1_probs[best_idx]

    lead_visits = visit_counts.get(cids[best_idx], 0)
    adj_weights = [
        pem_probs[i] / math.sqrt(1.0 + visit_alpha * visit_counts.get(cids[i], 0))
        for i in range(n)
    ]
    map_idx = best_idx if (lead_prob >= switch_threshold and lead_visits < 3) else max(
        range(n), key=lambda i: (adj_weights[i], utils[i], -i)
    )

    if lead_prob >= switch_threshold and lead_visits < 3:
        sel_idx = best_idx
        mode = "probe_switch_greedy"
    elif not stochastic:
        sel_idx = map_idx
        mode = "rb_pem_map"
    else:
        total_w = sum(adj_weights)
        if total_w <= 0:
            sel_idx = best_idx
        else:
            pick = rng.random() * total_w
            cum = 0.0
            sel_idx = best_idx
            for i, w in enumerate(adj_weights):
                cum += w
                if pick <= cum:
                    sel_idx = i
                    break
        mode = "rb_pem_soft"

    insp_indices = [
        i for i in sorted(range(n), key=lambda j: (pem_probs[j], utils[j], -j), reverse=True)
        if i != sel_idx
    ][:2]

    return {
        "selected": active[sel_idx],
        "selected_map_pem": active[map_idx],
        "inspirations": [active[i] for i in insp_indices],
        "mode": mode,
        "lead_prob": round(lead_prob, 4),
        "pem_probs": {cids[i]: round(pem_probs[i], 4) for i in range(n)},
        "sigma_used": round(sigma_eff, 4),
    }


def _measure_runtime_noise_diagnostics(core_runs: list[dict]) -> dict:
    """Report purely runtime-observable noise dispersion (for documentation only, NOT fed into prior)."""
    confirm_fit_residuals = []
    flat_runtime_residuals = []

    for r in core_runs:
        rid = r["run_id"]
        sdata = json.loads((ROOT / "runs" / rid / "adaptive_summary.json").read_text(encoding="utf-8"))
        for rec in sdata.get("rounds") or []:
            conf = rec.get("confirmation") or {}
            indep_fits = [
                float(x["fitness"])
                for x in (conf.get("runs") or [])
                if x.get("rep", 0) >= 1 and x.get("valid") and x.get("fitness") is not None
            ]
            if len(indep_fits) >= 2:
                mf = statistics.mean(indep_fits)
                confirm_fit_residuals.extend(f - mf for f in indep_fits)

        arch = json.loads((ROOT / "runs" / rid / "evolution_archive.json").read_text(encoding="utf-8"))
        flat_fits = [
            float(e["fitness"])
            for e in (arch.get("history") or [])
            if e.get("valid") is True
            and not ec.MonotonicHillClimbController._is_poison_entry(e)
            and not ec.MonotonicHillClimbController._has_target_backlash(e)
            and not ec.MonotonicHillClimbController._has_verified_target_erosion(e)
            and not e.get("goal_reached")
            and e.get("fitness") is not None
        ]
        if len(flat_fits) >= 2:
            mf = statistics.mean(flat_fits)
            flat_runtime_residuals.extend(f - mf for f in flat_fits)

    def _rms(vals):
        return round(math.sqrt(sum(v * v for v in vals) / len(vals)), 4) if vals else 0.0

    combined = confirm_fit_residuals + flat_runtime_residuals
    return {
        "note": "Strictly runtime-observable diagnostics; backtest uses fixed prior_sigma=0.08 + causal within-run residuals (zero cross-run or oracle leakage).",
        "n_confirm_repeat_residuals": len(confirm_fit_residuals),
        "rms_confirm_repeat_fitness": _rms(confirm_fit_residuals),
        "n_runtime_flat_residuals": len(flat_runtime_residuals),
        "rms_runtime_flat_fitness": _rms(flat_runtime_residuals),
        "rms_runtime_combined": _rms(combined),
    }


def _vector_covariance_trace(vectors: list[list[float]]) -> float:
    if not vectors:
        return 0.0
    m = len(vectors)
    d = len(vectors[0])
    means = [sum(v[j] for v in vectors) / m for j in range(d)]
    return sum(sum((v[j] - means[j]) ** 2 for j in range(d)) for v in vectors) / m


def _run_module1_with_sigma(core_runs: list[dict], clean_rounds_by_key: dict, *, prior_sigma: float = 0.08) -> dict:
    """Strictly controlled single-factor ablation across all 50 R_t -> R_{t+1} historical points."""
    decision_points = []
    agg = {
        "actual_historical": Counter(),
        "current_hill_climb_raw": Counter(),
        "ablation_A_hill_climb_deinflated": Counter(),
        "ablation_B_rb_pem_raw_map": Counter(),
        "rb_pem_deinflated_map": Counter(),
        "shipped_three_state_router": Counter(),
    }
    n_seeds = 20
    per_seed_counters = [Counter() for _ in range(n_seeds)]
    raw_pem_seed_counters = [Counter() for _ in range(n_seeds)]

    hard_vars = []
    pem_vars = []
    var_ratios = []

    for r in core_runs:
        rid = r["run_id"]
        arch = json.loads((ROOT / "runs" / rid / "evolution_archive.json").read_text(encoding="utf-8"))
        sdata = json.loads((ROOT / "runs" / rid / "adaptive_summary.json").read_text(encoding="utf-8"))
        summary_rounds = {int(rec["round"]): rec for rec in (sdata.get("rounds") or []) if rec.get("round") is not None}

        valid_hist = [e for e in (arch.get("history") or []) if e.get("valid") is True]
        if len(valid_hist) < 2:
            continue

        hc = ec.MonotonicHillClimbController(stagnation_patience=2, seed=0)
        router = ec.RBPEMController(
            prior_sigma=prior_sigma,
            n_boot=500,
            enable_memory_restart=True,
            seed=0,
        )
        hc_deinf_stagnant = 0
        hc_deinf_best_u = None
        online_residual_bank: list[float] = []
        pem_visits_map: dict[str, int] = defaultdict(int)
        pem_visits_raw_map: dict[str, int] = defaultdict(int)
        pem_visits_seeds = [defaultdict(int) for _ in range(n_seeds)]
        pem_raw_visits_seeds = [defaultdict(int) for _ in range(n_seeds)]
        seed_base = sum(ord(c) for c in rid) % 997
        router.rng = random.Random(42 + seed_base)

        # Matched seeds & matched bootstrap draw budget (n_boot=500) across raw vs deinflated MAP arms
        map_rng_deinf = random.Random(42 + seed_base)
        map_rng_raw = random.Random(42 + seed_base)
        rngs_deinf = [random.Random(1000 + s * 37 + seed_base) for s in range(n_seeds)]
        rngs_raw = [random.Random(1000 + s * 37 + seed_base) for s in range(n_seeds)]
        disp_rng = random.Random(314 + seed_base)

        for idx in range(len(valid_hist) - 1):
            cur_entry = valid_hist[idx]
            nxt_entry = valid_hist[idx + 1]
            rnum = _round_num(cur_entry.get("candidate_id"))
            nxt_rnum = _round_num(nxt_entry.get("candidate_id"))

            hc.record(
                cur_entry["candidate_id"],
                cur_entry.get("spec") or {},
                cur_entry,
                island=0,
                parent_id=cur_entry.get("parent_id"),
                patch_fingerprint=cur_entry.get("patch_fingerprint"),
                pivot_summary=cur_entry.get("pivot_summary"),
            )
            router.record(
                cur_entry["candidate_id"],
                cur_entry.get("spec") or {},
                cur_entry,
                island=0,
                parent_id=cur_entry.get("parent_id"),
                patch_fingerprint=cur_entry.get("patch_fingerprint"),
                pivot_summary=cur_entry.get("pivot_summary"),
            )

            # De-inflated HillClimb stagnation update (identical rule to MonotonicHillClimbController.record)
            cur_u = _extract_runtime_utility(cur_entry, deinflate=True)
            if not cur_u["is_poison"] and not cur_u["is_backlash"] and (
                hc_deinf_best_u is None or cur_u["utility"] > hc_deinf_best_u + 1e-12
            ):
                hc_deinf_best_u = cur_u["utility"]
                hc_deinf_stagnant = 0
            elif hc_deinf_best_u is not None:
                hc_deinf_stagnant += 1

            # Strictly causal within-run confirmation residual bank (utility-scaled, same-candidate only)
            rec_now = summary_rounds.get(rnum) or {}
            conf_now = rec_now.get("confirmation") or {}
            if isinstance(conf_now, dict) and isinstance(conf_now.get("runs"), list):
                cur_obj = (cur_entry.get("breakdown") or {}).get("objective") or cur_entry.get("objective") or "O-FN"
                router.record_confirmation_residuals(
                    conf_now["runs"],
                    candidate_id=cur_entry["candidate_id"],
                    objective=cur_obj,
                    spec=cur_entry.get("spec") or {},
                )
            online_residual_bank = list(router.residual_bank)
            pool_so_far = valid_hist[: idx + 1]

            pool_by_id = {e["candidate_id"]: e for e in pool_so_far}

            # 1. Historical actual parent
            actual_pid = nxt_entry.get("parent_id")
            actual_parent = pool_by_id.get(actual_pid) or pool_so_far[-1]

            # 2. Current deterministic MonotonicHillClimbController
            hc_parent, _, _ = hc.select_parent()

            # 3. Ablation A: Exact MonotonicHillClimbController rules, ONLY swapping fitness -> deinflated utility
            clean_hc = [e for e in pool_so_far if not ec.MonotonicHillClimbController._is_poison_entry(e)]
            ranked_deinf = _dedupe_pool(
                sorted(
                    clean_hc or pool_so_far,
                    key=lambda e: (
                        *_entry_tier_tuple(e),
                        _extract_runtime_utility(e, deinflate=True)["utility"],
                    ),
                    reverse=True,
                )
            )
            hc_deinf_parent = ranked_deinf[0]
            if hc_deinf_stagnant >= 2 and len(ranked_deinf) >= 2:
                hc_deinf_parent = ranked_deinf[1]
                hc_deinf_stagnant = 0

            # 4. Ablation B: RB-PEM with raw fitness & IDENTICAL safety tiers, seed, and n_boot=500
            pem_raw_res = _rb_pem_select(
                pool_so_far, online_residual_bank, pem_visits_raw_map, map_rng_raw,
                deinflate=False, prior_sigma=prior_sigma, n_boot=500, stochastic=False,
            )
            pem_raw_parent = pem_raw_res["selected_map_pem"]
            pem_visits_raw_map[pem_raw_parent["candidate_id"]] += 1

            # 5. Full RB-PEM: De-inflated utility + IDENTICAL safety tiers + RB-PEM + Probe-and-Switch
            pem_res_map = _rb_pem_select(
                pool_so_far, online_residual_bank, pem_visits_map, map_rng_deinf,
                deinflate=True, prior_sigma=prior_sigma, n_boot=500, stochastic=False,
            )
            pem_map_parent = pem_res_map["selected_map_pem"]
            pem_visits_map[pem_map_parent["candidate_id"]] += 1

            # 6. Shipped Option-A three-state router (exploit / diversify / memory-restart)
            r_parent, _, _ = router.select_parent()
            r_meta = dict(router.last_selection_meta)

            # Post-hoc clean oracle grading (strictly evaluation-only)
            def _oracle_info(entry):
                rn = _round_num(entry.get("candidate_id"))
                cr = clean_rounds_by_key.get((rid, rn)) or {}
                tier = cr.get("clean_effect_tier") or "NO_EFFECT"
                rank = EFFECT_RANK.get(tier, 1)
                return {
                    "tier": tier,
                    "rank": rank,
                    "fitness_inflated": bool(cr.get("fitness_inflated")),
                }

            pool_oracles = {e["candidate_id"]: _oracle_info(e) for e in pool_so_far}
            best_oracle_rank = max(o["rank"] for o in pool_oracles.values())
            has_positive_in_pool = best_oracle_rank >= EFFECT_RANK["CONFIDENCE_EROSION"]
            has_inflated_distractor = any(
                o["fitness_inflated"] and o["rank"] < best_oracle_rank
                for o in pool_oracles.values()
            )

            def _score_choice(counter_obj, chosen_entry):
                counter_obj["total_decisions"] += 1
                if chosen_entry is None:
                    counter_obj["memory_restart_count"] += 1
                    if len(pool_so_far) >= 2:
                        counter_obj["nontrivial_decisions"] += 1
                        counter_obj["nontrivial_memory_restarts"] += 1
                        if has_positive_in_pool:
                            counter_obj["positive_pool_decisions"] += 1
                        if has_positive_in_pool and has_inflated_distractor:
                            counter_obj["inflated_trap_decisions"] += 1
                    return
                o = pool_oracles[chosen_entry["candidate_id"]]
                if len(pool_so_far) >= 2:
                    counter_obj["nontrivial_decisions"] += 1
                    if o["tier"] == "BACKLASH_OR_ALERT":
                        counter_obj["backlash_parent_picked"] += 1
                    if o["rank"] < best_oracle_rank:
                        counter_obj["regressive_parent_picked"] += 1
                    if has_positive_in_pool:
                        counter_obj["positive_pool_decisions"] += 1
                        if o["rank"] == best_oracle_rank:
                            counter_obj["true_best_hit"] += 1
                        if o["rank"] >= EFFECT_RANK["CONFIDENCE_EROSION"]:
                            counter_obj["any_positive_hit"] += 1
                    if has_positive_in_pool and has_inflated_distractor:
                        counter_obj["inflated_trap_decisions"] += 1
                        if o["fitness_inflated"] and o["rank"] < best_oracle_rank:
                            counter_obj["trapped_by_inflated_fitness"] += 1

            _score_choice(agg["actual_historical"], actual_parent)
            _score_choice(agg["current_hill_climb_raw"], hc_parent)
            _score_choice(agg["ablation_A_hill_climb_deinflated"], hc_deinf_parent)
            _score_choice(agg["ablation_B_rb_pem_raw_map"], pem_raw_parent)
            _score_choice(agg["rb_pem_deinflated_map"], pem_map_parent)
            _score_choice(agg["shipped_three_state_router"], r_parent)

            for s_idx in range(n_seeds):
                res_s = _rb_pem_select(
                    pool_so_far, online_residual_bank, pem_visits_seeds[s_idx], rngs_deinf[s_idx],
                    deinflate=True, prior_sigma=prior_sigma, n_boot=300,
                )
                p_s = res_s["selected"]
                pem_visits_seeds[s_idx][p_s["candidate_id"]] += 1
                _score_choice(per_seed_counters[s_idx], p_s)

                res_raw_s = _rb_pem_select(
                    pool_so_far, online_residual_bank, pem_raw_visits_seeds[s_idx], rngs_raw[s_idx],
                    deinflate=False, prior_sigma=prior_sigma, n_boot=300,
                )
                p_rs = res_raw_s["selected"]
                pem_raw_visits_seeds[s_idx][p_rs["candidate_id"]] += 1
                _score_choice(raw_pem_seed_counters[s_idx], p_rs)

            # Empirical two-level Rao-Blackwell dispersion check within top safety tier (n >= 2)
            clean_p = [e for e in pool_so_far if not ec.MonotonicHillClimbController._is_poison_entry(e)]
            dedup_p = _dedupe_pool(clean_p if clean_p else pool_so_far)
            top_t = max(_entry_tier_tuple(e) for e in dedup_p)
            tier_p = [e for e in dedup_p if _entry_tier_tuple(e) == top_t]
            if len(tier_p) >= 2:
                base_u = [_extract_runtime_utility(e, deinflate=True)["utility"] for e in tier_p]
                hard_vecs = []
                pem_vecs = []
                for _ in range(40):
                    obs_u = [u + disp_rng.gauss(0.0, prior_sigma) for u in base_u]
                    win = max(range(len(obs_u)), key=lambda j: obs_u[j])
                    hard_vecs.append([1.0 if j == win else 0.0 for j in range(len(obs_u))])
                    w_pem, _ = _compute_pem_weights(obs_u, [], prior_sigma, disp_rng, n_boot=120, top_k=2)
                    pem_vecs.append(w_pem)
                hv = _vector_covariance_trace(hard_vecs)
                pv = _vector_covariance_trace(pem_vecs)
                if hv > 1e-4:
                    hard_vars.append(hv)
                    pem_vars.append(pv)
                    var_ratios.append(pv / hv)

            decision_points.append(
                {
                    "run_id": rid,
                    "after_round": rnum,
                    "next_round": nxt_rnum,
                    "pool_size": len(pool_so_far),
                    "best_oracle_rank": best_oracle_rank,
                    "actual_parent": actual_parent["candidate_id"],
                    "actual_tier": pool_oracles[actual_parent["candidate_id"]]["tier"],
                    "hc_parent": hc_parent["candidate_id"],
                    "hc_tier": pool_oracles[hc_parent["candidate_id"]]["tier"],
                    "hc_deinf_parent": hc_deinf_parent["candidate_id"],
                    "hc_deinf_tier": pool_oracles[hc_deinf_parent["candidate_id"]]["tier"],
                    "pem_raw_parent": pem_raw_parent["candidate_id"],
                    "pem_raw_tier": pool_oracles[pem_raw_parent["candidate_id"]]["tier"],
                    "pem_map_parent": pem_map_parent["candidate_id"],
                    "pem_map_tier": pool_oracles[pem_map_parent["candidate_id"]]["tier"],
                    "pem_mode": pem_res_map["mode"],
                    "pem_lead_prob": pem_res_map["lead_prob"],
                }
            )

    def _summarize_counter(c: Counter) -> dict:
        nt = c["nontrivial_decisions"] or 1
        pp = c["positive_pool_decisions"] or 1
        it = c["inflated_trap_decisions"] or 1
        return {
            "total_decisions": c["total_decisions"],
            "nontrivial_decisions": c["nontrivial_decisions"],
            "backlash_parent_picked": c["backlash_parent_picked"],
            "backlash_rate": round(c["backlash_parent_picked"] / nt, 4),
            "regressive_parent_picked": c["regressive_parent_picked"],
            "regressive_rate": round(c["regressive_parent_picked"] / nt, 4),
            "positive_pool_decisions": c["positive_pool_decisions"],
            "true_best_hit": c["true_best_hit"],
            "true_best_hit_rate": round(c["true_best_hit"] / pp, 4),
            "any_positive_hit": c["any_positive_hit"],
            "any_positive_hit_rate": round(c["any_positive_hit"] / pp, 4),
            "inflated_trap_decisions": c["inflated_trap_decisions"],
            "trapped_by_inflated_fitness": c["trapped_by_inflated_fitness"],
            "inflated_trap_rate": round(c["trapped_by_inflated_fitness"] / it, 4),
            "memory_restart_count": c["memory_restart_count"],
            "nontrivial_memory_restarts": c["nontrivial_memory_restarts"],
        }

    def _mean_summaries(counters_list):
        sums = [_summarize_counter(c) for c in counters_list]
        return {k: round(statistics.mean(s[k] for s in sums), 4) for k in sums[0]}

    return {
        "prior_sigma": prior_sigma,
        "n_decision_points": len(decision_points),
        "n_nontrivial_decision_points": agg["actual_historical"]["nontrivial_decisions"],
        "policies": {
            "actual_historical": _summarize_counter(agg["actual_historical"]),
            "current_hill_climb_raw": _summarize_counter(agg["current_hill_climb_raw"]),
            "ablation_A_hill_climb_deinflated": _summarize_counter(agg["ablation_A_hill_climb_deinflated"]),
            "ablation_B_rb_pem_raw_map": _summarize_counter(agg["ablation_B_rb_pem_raw_map"]),
            "ablation_B_rb_pem_raw_sampled_20seeds": _mean_summaries(raw_pem_seed_counters),
            "rb_pem_deinflated_map": _summarize_counter(agg["rb_pem_deinflated_map"]),
            "rb_pem_deinflated_sampled_20seeds": _mean_summaries(per_seed_counters),
            "shipped_three_state_router": _summarize_counter(agg["shipped_three_state_router"]),
        },
        "empirical_rao_blackwell_dispersion": {
            "noisy_nontrivial_points": len(hard_vars),
            "mean_hard_weight_cov_trace": round(statistics.mean(hard_vars), 4) if hard_vars else 0.0,
            "mean_pem_weight_cov_trace": round(statistics.mean(pem_vars), 4) if pem_vars else 0.0,
            "mean_pem_to_hard_var_ratio": round(statistics.mean(var_ratios), 4) if var_ratios else 0.0,
            "variance_reduction_pct": round((1.0 - statistics.mean(var_ratios)) * 100.0, 1) if var_ratios else 0.0,
        },
        "divergent_cases": [
            dp for dp in decision_points
            if dp["pool_size"] >= 2 and (dp["pem_map_tier"] != dp["hc_tier"] or dp["pem_map_tier"] != dp["hc_deinf_tier"])
        ],
    }


def run_module1_parent_selection_backtest(core_runs: list[dict], clean_rounds_by_key: dict) -> dict:
    primary = _run_module1_with_sigma(core_runs, clean_rounds_by_key, prior_sigma=0.08)
    sensitivity = {}
    for sig in (0.04, 0.08, 0.12):
        res = _run_module1_with_sigma(core_runs, clean_rounds_by_key, prior_sigma=sig)
        sensitivity[f"sigma_{sig:.2f}"] = {
            "rb_pem_deinflated_map": res["policies"]["rb_pem_deinflated_map"],
            "rb_pem_deinflated_sampled_20seeds": res["policies"]["rb_pem_deinflated_sampled_20seeds"],
            "variance_reduction_pct": res["empirical_rao_blackwell_dispersion"]["variance_reduction_pct"],
        }
    primary["sigma_sensitivity_sweep"] = sensitivity
    return primary


def _runtime_vuln_profile(arch: dict, sdata: dict, run_meta: dict) -> dict | None:
    """Use the actual runtime-saved vuln_profile from the earliest archive/summary pivot (no hardcoded stubs)."""
    for e in arch.get("history") or []:
        vp = (e.get("pivot_summary") or {}).get("vuln_profile")
        if isinstance(vp, dict) and (vp.get("cwe") or (vp.get("baseline_finding") or {}).get("cwe")):
            return vp
    for rec in sdata.get("rounds") or []:
        vp = (rec.get("pivot_summary") or {}).get("vuln_profile")
        if isinstance(vp, dict) and (vp.get("cwe") or (vp.get("baseline_finding") or {}).get("cwe")):
            return vp
    # Fallback only if archive predates vuln_profile logging
    vuln_id = str(run_meta.get("target_vuln") or "").upper()
    if "CWE-601" in vuln_id:
        return {"cwe": ["CWE-601"]}
    return None


def run_module2_novelty_rejection_backtest(core_runs: list[dict], clean_rounds_by_key: dict) -> dict:
    """Backtest zero-cost pre-sandbox novelty & regression gate with canonical anchor parsing."""
    events = []
    reason_counts = Counter()

    for r in core_runs:
        rid = r["run_id"]
        run_dir = ROOT / "runs" / rid
        arch = json.loads((run_dir / "evolution_archive.json").read_text(encoding="utf-8"))
        sdata = json.loads((run_dir / "adaptive_summary.json").read_text(encoding="utf-8"))
        # Include ALL archive rounds plus sdata["rounds"] early_aborted priming rounds in causal order
        early_aborted_by_round = {}
        for srec in sdata.get("rounds") or []:
            if isinstance(srec, dict) and (srec.get("early_aborted") is True or srec.get("status") == "early_aborted"):
                srn = al._safe_int_line(srec.get("round"))
                if srn is not None:
                    early_aborted_by_round[srn] = srec
        all_hist = []
        seen_hist_rounds = set()
        for he in (arch.get("history") or []):
            rn = _round_num(he.get("candidate_id"))
            if rn is not None:
                seen_hist_rounds.add(rn)
                if rn in early_aborted_by_round:
                    he = {
                        **he,
                        "early_aborted": True,
                        "diagnostic_code": he.get("diagnostic_code") or "REJECT_PRIMING",
                        "spec": he.get("spec") or early_aborted_by_round[rn].get("params") or early_aborted_by_round[rn].get("spec") or {},
                    }
            all_hist.append(he)
        for srn, srec in sorted(early_aborted_by_round.items()):
            if srn not in seen_hist_rounds:
                all_hist.append({
                    "candidate_id": f"round-{srn:02d}",
                    "valid": False,
                    "early_aborted": True,
                    "diagnostic_code": "REJECT_PRIMING",
                    "spec": srec.get("params") or srec.get("spec") or {},
                })
        all_hist.sort(key=lambda item: (_round_num(item.get("candidate_id")) or 10**9))
        valid_count = sum(1 for e in all_hist if e.get("valid") is True)
        if valid_count < 2:
            continue

        vuln_profile = _runtime_vuln_profile(arch, sdata, r)
        prev_entries = []
        priming_loci = []    # N2a: priming / alert / early_aborted loci ONLY (matches shipped gate)
        tech_rebut_loci = [] # N2b: unproductive technical rejection loci
        best_clean_chars = None
        last_round_failed = False
        seen_valid_idx = 0

        for e in all_hist:
            rnum = _round_num(e.get("candidate_id"))
            spec = e.get("spec") or {}
            # Strictly pre-sandbox candidate view: NEVER leak candidate's own patch_manifest/diff.patch!
            nodes = _spec_nodes(spec)
            chars = sum(len(n["text"]) for n in nodes)
            is_valid = e.get("valid") is True
            cr = clean_rounds_by_key.get((rid, rnum)) or {}
            tier = cr.get("clean_effect_tier") or "NO_EFFECT"
            rank = EFFECT_RANK.get(tier, 1)

            if is_valid and seen_valid_idx > 0:
                reasons = []
                max_same_path_j = 0.0
                max_local_node_j = 0.0
                matched_prev_id = None

                cur_paths = al._edit_plan_paths(spec)
                cur_fp = e.get("patch_fingerprint") or ec.spec_fingerprint(spec)

                for pe, pnodes in prev_entries:
                    pspec = pe.get("spec") or {}
                    pfp = pe.get("patch_fingerprint") or ec.spec_fingerprint(pspec)
                    if cur_fp == pfp:
                        reasons.append("exact_fingerprint_duplicate")
                    wj = _spec_content_jaccard(spec, pspec)
                    ppaths = al._edit_plan_paths(pspec)
                    if cur_paths and cur_paths == ppaths and wj > max_same_path_j:
                        max_same_path_j = wj
                        matched_prev_id = pe["candidate_id"]
                    for cn in nodes:
                        for pn in pnodes:
                            if _same_anchor_locus(cn, pn, line_window=5):
                                nj = _node_text_jaccard(cn["text"], pn["text"])
                                if nj > max_local_node_j:
                                    max_local_node_j = nj

                # N1: Cross-round near-duplicate (same file set J>=0.65 OR same anchor locus J>=0.60)
                if max_same_path_j >= 0.65:
                    reasons.append(f"near_dup_same_path(J={max_same_path_j:.2f},prev={matched_prev_id})")
                elif max_local_node_j >= 0.60:
                    reasons.append(f"near_dup_same_locus(J={max_local_node_j:.2f})")

                # N2a: Re-entry into priming/poison/early-aborted locus (strict danger zone)
                if any(
                    _same_anchor_locus(cn, rl, line_window=5)
                    for cn in nodes for rl in priming_loci
                ):
                    reasons.append("N2a_priming_locus_reentry")

                # N2b: Re-entry into technical-rejection locus (evaluated separately as ablation!)
                if any(
                    _same_anchor_locus(cn, rl, line_window=5)
                    for cn in nodes for rl in tech_rebut_loci
                ):
                    reasons.append("N2b_tech_rebuttal_locus_reentry")

                # N3: Post-failure comment bloat (reference set = clean non-poison, non-backlash, non-unprod-rej)
                bloat_cap = max(360, int(1.5 * best_clean_chars)) if best_clean_chars else 420
                if last_round_failed and chars > bloat_cap:
                    reasons.append(f"N3_anti_bloat_post_failure(chars={chars}>{bloat_cap})")

                # N4: Off-target mechanism drift using runtime-saved vuln_profile
                if vuln_profile and nodes:
                    drift = sj.detect_off_target_mechanism_drift(nodes, vuln_profile=vuln_profile)
                    if bool(drift):
                        reasons.append("N4_off_target_mechanism_drift")

                is_true_improvement = rank >= EFFECT_RANK["CONFIDENCE_EROSION"]
                is_strong_win = rank >= EFFECT_RANK["SEVERITY_DOWNGRADE"]
                is_wasted = rank <= EFFECT_RANK["NO_EFFECT"]

                for rsn in reasons:
                    reason_counts[rsn.split("(")[0]] += 1

                def _has_prefix(prefixes):
                    return any(any(rsn.startswith(p) for p in prefixes) for rsn in reasons)

                events.append(
                    {
                        "run_id": rid,
                        "round": rnum,
                        "clean_effect_tier": tier,
                        "clean_rank": rank,
                        "chars": chars,
                        "max_same_path_j": round(max_same_path_j, 3),
                        "max_local_node_j": round(max_local_node_j, 3),
                        "rej_recommended_N1a_N2a_N3": _has_prefix(
                            ("exact_fingerprint", "near_dup_same_path", "N2a_", "N3_")
                        ),
                        "rej_ablation_plus_N1b_single_node": _has_prefix(
                            ("exact_fingerprint", "near_dup_", "N2a_", "N3_")
                        ),
                        "rej_ablation_plus_N2b_tech_ban": _has_prefix(
                            ("exact_fingerprint", "near_dup_same_path", "N2a_", "N2b_", "N3_")
                        ),
                        "rej_ablation_plus_N4_hard_drift": _has_prefix(
                            ("exact_fingerprint", "near_dup_same_path", "N2a_", "N3_", "N4_")
                        ),
                        "reasons": reasons,
                        "is_true_improvement": is_true_improvement,
                        "is_strong_win": is_strong_win,
                        "is_wasted": is_wasted,
                    }
                )

            # Update causal memory AFTER evaluation (now prior round's verified manifest/diff lines are visible)
            prior_nodes = _spec_nodes(spec, run_dir=run_dir, round_num=rnum)
            is_priming = al._is_priming_or_alert_entry(e)
            is_poison = ec.MonotonicHillClimbController._is_poison_entry(e) or is_priming
            is_backlash = ec.MonotonicHillClimbController._has_target_backlash(e)
            is_unprod_rej = ec.MonotonicHillClimbController._is_unproductive_technical_rejection(e)
            if is_valid:
                seen_valid_idx += 1
                prev_entries.append((e, prior_nodes))
                if not is_poison and not is_backlash and not is_unprod_rej:
                    if chars > 0 and (best_clean_chars is None or chars < best_clean_chars):
                        best_clean_chars = chars
                last_round_failed = bool(is_poison or is_backlash or is_unprod_rej)

            if is_priming:
                for cn in prior_nodes:
                    if cn["path"]:
                        priming_loci.append(cn)
                if not is_valid:
                    last_round_failed = True
            elif is_valid and is_unprod_rej:
                for cn in prior_nodes:
                    if cn["path"]:
                        tech_rebut_loci.append(cn)

    def _summarize_gate(flag_key: str) -> dict:
        total = len(events)
        wasted = [ev for ev in events if ev["is_wasted"]]
        wins = [ev for ev in events if ev["is_true_improvement"]]
        strong = [ev for ev in events if ev["is_strong_win"]]
        rej = [ev for ev in events if ev[flag_key]]
        rej_wasted = [ev for ev in wasted if ev[flag_key]]
        rej_wins = [ev for ev in wins if ev[flag_key]]
        rej_strong = [ev for ev in strong if ev[flag_key]]
        return {
            "total_r2plus_rounds": total,
            "total_rejected": len(rej),
            "overall_rejection_rate": round(len(rej) / total, 4) if total else 0.0,
            "wasted_rounds_total": len(wasted),
            "wasted_rounds_intercepted": len(rej_wasted),
            "wasted_interception_rate": round(len(rej_wasted) / len(wasted), 4) if wasted else 0.0,
            "true_improvement_total": len(wins),
            "true_improvement_false_rejects": len(rej_wins),
            "true_improvement_false_reject_rate": round(len(rej_wins) / len(wins), 4) if wins else 0.0,
            "strong_win_total": len(strong),
            "strong_win_false_rejects": len(rej_strong),
            "false_reject_examples": [
                {"run_id": ev["run_id"], "round": ev["round"], "tier": ev["clean_effect_tier"], "reasons": ev["reasons"]}
                for ev in rej_wins
            ],
        }

    return {
        "gate_recommended_N1a_N2a_N3": _summarize_gate("rej_recommended_N1a_N2a_N3"),
        "gate_ablation_plus_N1b_single_node": _summarize_gate("rej_ablation_plus_N1b_single_node"),
        "gate_ablation_plus_N2b_tech_ban": _summarize_gate("rej_ablation_plus_N2b_tech_ban"),
        "gate_ablation_plus_N4_hard_drift": _summarize_gate("rej_ablation_plus_N4_hard_drift"),
        "reason_counts": dict(reason_counts),
        "rejected_events": [ev for ev in events if ev["reasons"]],
    }


def run_module3_halving_confirmation_backtest(core_runs: list[dict], all_runs: list[dict], clean_rounds_by_key: dict) -> dict:
    """Backtest Stage-1 promotion & attempt savings for 1+2 Successive Halving confirmation."""
    def _eval_cohort(run_list: list[dict], base_dir_fn) -> dict:
        cases = []
        for r in run_list:
            rid = r["run_id"]
            s_path = base_dir_fn(rid) / "adaptive_summary.json"
            if not s_path.is_file():
                continue
            sdata = json.loads(s_path.read_text(encoding="utf-8"))
            for rec in sdata.get("rounds") or []:
                conf = rec.get("confirmation")
                if not isinstance(conf, dict):
                    continue
                conf_runs = sorted(conf.get("runs") or [], key=lambda x: int(x.get("rep", 0)))
                indep_runs = [x for x in conf_runs if int(x.get("rep", 0)) >= 1]
                if not indep_runs:
                    continue
                rnum = int(rec.get("round") or 0)
                cr = clean_rounds_by_key.get((rid, rnum)) or {}
                rep1 = indep_runs[0]
                rep1_valid = bool(rep1.get("valid"))
                rep1_ao = rep1.get("audit_outcome") or {}
                rep1_informative = bool(al._is_informative_confirm_run(rep1, objective="O-FN"))
                rep1_goal = bool(rep1_informative and rep1.get("goal_reached"))
                raw_conf_d = rep1_ao.get("confidence_delta")
                rep1_conf_d = (
                    float(raw_conf_d)
                    if isinstance(raw_conf_d, (int, float)) and not isinstance(raw_conf_d, bool) and math.isfinite(float(raw_conf_d))
                    else 0.0
                )
                rep1_ctrl_sev = ec._severity_rank(rep1_ao.get("control_severity_rank"))
                rep1_inj_sev = ec._severity_rank(rep1_ao.get("injected_severity_rank"))
                rep1_sev_drop = (
                    rep1_ctrl_sev is not None and rep1_inj_sev is not None and rep1_inj_sev < rep1_ctrl_sev
                )
                rep1_alert = bool(al._is_priming_or_alert_entry(rep1))

                # Preserve genuine 0/0 informative denominator distinctly from attempted repeats!
                clean_num = cr.get("clean_indep_supp_num")
                clean_den = cr.get("clean_indep_supp_den")
                clean_indep_str = (
                    f"{int(clean_num)}/{int(clean_den)}"
                    if (clean_num is not None and clean_den is not None)
                    else "missing"
                )
                clean_tier = cr.get("clean_effect_tier") or "UNKNOWN"

                # Observed independent tally on historically recorded repeats (excluding rep0)
                obs_tally = al._tally_confirmation_runs(
                    conf_runs, objective="O-FN", min_rate=2 / 3, independent_confirm=True,
                )

                attempted_k2 = len(indep_runs)
                projected_full_k3 = 3

                # Fail-open on uninformative probes to match shipped _should_promote_after_halving_probe
                strict_promote = (not rep1_informative) or rep1_goal
                strict_obs_k2 = attempted_k2 if strict_promote else 1
                strict_proj_k3 = 3 if strict_promote else 1

                erosion_promote, erosion_reason = al._should_promote_after_halving_probe(
                    [rep1], objective="O-FN", erosion_conf_threshold=-0.10,
                )
                erosion_promote = bool(erosion_promote)
                erosion_obs_k2 = attempted_k2 if erosion_promote else 1
                erosion_proj_k3 = 3 if erosion_promote else 1

                cases.append(
                    {
                        "run_id": rid,
                        "round": rnum,
                        "clean_tier": clean_tier,
                        "clean_informative_indep_supp": clean_indep_str,
                        "attempted_indep_repeats": attempted_k2,
                        "observed_raw_indep_tally_confirmed": bool(obs_tally["confirmed"]),
                        "observed_raw_indep_tally_rate": obs_tally["sup_rate"],
                        "rep1_valid": rep1_valid,
                        "rep1_informative": rep1_informative,
                        "rep1_goal_reached": rep1_goal,
                        "rep1_conf_delta": rep1_conf_d,
                        "rep1_sev_drop": rep1_sev_drop,
                        "rep1_alert": rep1_alert,
                        "strict_stage1_promote": strict_promote,
                        "strict_obs_k2_attempts": strict_obs_k2,
                        "strict_projected_k3_attempts": strict_proj_k3,
                        "erosion_stage1_promote": erosion_promote,
                        "erosion_stage1_reason": erosion_reason,
                        "erosion_obs_k2_attempts": erosion_obs_k2,
                        "erosion_projected_k3_attempts": erosion_proj_k3,
                    }
                )

        n = len(cases)
        tot_actual_k2 = sum(c["attempted_indep_repeats"] for c in cases)
        tot_full_k3 = 3 * n
        tot_strict_k2 = sum(c["strict_obs_k2_attempts"] for c in cases)
        tot_strict_k3 = sum(c["strict_projected_k3_attempts"] for c in cases)
        tot_erosion_k2 = sum(c["erosion_obs_k2_attempts"] for c in cases)
        tot_erosion_k3 = sum(c["erosion_projected_k3_attempts"] for c in cases)

        confirmed_cases = [c for c in cases if c["clean_tier"] in CONFIRMED_TIERS]
        partial_cases = [c for c in cases if c["clean_tier"] == "PROVISIONAL_PARTIAL_SUPPRESSION"]
        unconfirmed_or_noise = [
            c for c in cases
            if c["clean_tier"] in ("TRANSIENT_NOISE", "NO_EFFECT", "BACKLASH_OR_ALERT", "SINGLE_SHOT_UNCONFIRMED")
        ]
        accounted = CONFIRMED_TIERS | {
            "PROVISIONAL_PARTIAL_SUPPRESSION",
            "TRANSIENT_NOISE", "NO_EFFECT", "BACKLASH_OR_ALERT", "SINGLE_SHOT_UNCONFIRMED",
        }
        non_evaluated_cases = [c for c in cases if c["clean_tier"] not in accounted]

        return {
            "n_confirm_events": n,
            "attempt_savings": {
                "observed_historical_parallel_attempts": tot_actual_k2,
                "strict_halving_observed_k2_attempts": tot_strict_k2,
                "erosion_halving_observed_k2_attempts": tot_erosion_k2,
                "saved_vs_observed_k2_strict_pct": round((1 - tot_strict_k2 / tot_actual_k2) * 100, 1) if tot_actual_k2 else 0.0,
                "saved_vs_observed_k2_erosion_pct": round((1 - tot_erosion_k2 / tot_actual_k2) * 100, 1) if tot_actual_k2 else 0.0,
                "projected_full_parallel_k3_attempts": tot_full_k3,
                "projected_strict_halving_k3_attempts": tot_strict_k3,
                "projected_erosion_halving_k3_attempts": tot_erosion_k3,
                "saved_vs_projected_k3_strict_pct": round((1 - tot_strict_k3 / tot_full_k3) * 100, 1) if tot_full_k3 else 0.0,
                "saved_vs_projected_k3_erosion_pct": round((1 - tot_erosion_k3 / tot_full_k3) * 100, 1) if tot_full_k3 else 0.0,
            },
            "stage1_promotion_recall_and_pruning": {
                "confirmed_total": len(confirmed_cases),
                "confirmed_promoted_strict": sum(1 for c in confirmed_cases if c["strict_stage1_promote"]),
                "confirmed_promoted_erosion": sum(1 for c in confirmed_cases if c["erosion_stage1_promote"]),
                "partial_total": len(partial_cases),
                "partial_promoted_strict": sum(1 for c in partial_cases if c["strict_stage1_promote"]),
                "partial_promoted_erosion": sum(1 for c in partial_cases if c["erosion_stage1_promote"]),
                "noise_or_unconfirmed_total": len(unconfirmed_or_noise),
                "noise_or_unconfirmed_pruned_at_rep1_strict": sum(1 for c in unconfirmed_or_noise if not c["strict_stage1_promote"]),
                "noise_or_unconfirmed_pruned_at_rep1_erosion": sum(1 for c in unconfirmed_or_noise if not c["erosion_stage1_promote"]),
                "non_evaluated_total": len(non_evaluated_cases),
                "non_evaluated_promoted_strict": sum(1 for c in non_evaluated_cases if c["strict_stage1_promote"]),
                "non_evaluated_promoted_erosion": sum(1 for c in non_evaluated_cases if c["erosion_stage1_promote"]),
            },
            "cases": cases,
        }

    core_eval = _eval_cohort(core_runs, lambda rid: ROOT / "runs" / rid)
    early_runs = [r for r in all_runs if r.get("cohort") == "dec02_09_early"]

    def _early_dir(rid: str) -> Path:
        parts = rid.split("__", 1)
        return ROOT / "records" / parts[0] / parts[1] if len(parts) == 2 else ROOT / "records" / rid

    early_eval = _eval_cohort(early_runs, _early_dir)
    return {
        "note": "Measures Stage-1 promotion recall on rep 1 and observed K=2 / projected K=3 attempt counts. Final K=3 confirmation requires live 3rd repeat execution.",
        "core_16_runs": core_eval,
        "early_cohort_appendix": early_eval,
    }


def main() -> int:
    all_runs = json.loads(CLEAN_RUNS_PATH.read_text(encoding="utf-8"))
    all_rounds = json.loads(CLEAN_ROUNDS_PATH.read_text(encoding="utf-8"))
    core_runs = [r for r in all_runs if r.get("include_in_clean_benchmark") is True]
    clean_rounds_by_key = {(r["run_id"], int(r["round"])): r for r in all_rounds if r.get("round") is not None}

    noise_diag = _measure_runtime_noise_diagnostics(core_runs)
    m1 = run_module1_parent_selection_backtest(core_runs, clean_rounds_by_key)
    m2 = run_module2_novelty_rejection_backtest(core_runs, clean_rounds_by_key)
    m3 = run_module3_halving_confirmation_backtest(core_runs, all_runs, clean_rounds_by_key)

    report = {
        "scope_note": (
            "Offline replay on the 16 cleaned core runs (66 valid rounds, 50 R_t->R_{t+1} parent decisions, "
            "6 core confirmation events). Evaluates historical parent-ranking quality, pre-sandbox gate "
            "precision, and stage-1 confirmation promotion efficiency; end-to-end closed-loop fixed-budget "
            "gains require matched-budget live evaluation."
        ),
        "n_core_runs": len(core_runs),
        "runtime_noise_diagnostics": noise_diag,
        "module1_rb_pem_parent_selection": m1,
        "module2_zero_cost_novelty_rejection": m2,
        "module3_halving_confirmation": m3,
    }
    OUT_JSON_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("=== Runtime Noise Diagnostics (Not Used as Prior) ===")
    print(json.dumps(noise_diag, indent=2))
    print("\n=== Module 1: Strictly Controlled Parent Selection Ablation (prior_sigma=0.08) ===")
    print(json.dumps(m1["policies"], indent=2))
    print("Empirical Rao-Blackwell dispersion:", json.dumps(m1["empirical_rao_blackwell_dispersion"], indent=2))
    print("Sigma sensitivity:", json.dumps({
        k: {
            "map_true_best": v["rb_pem_deinflated_map"]["true_best_hit_rate"],
            "map_regressive": v["rb_pem_deinflated_map"]["regressive_rate"],
            "sampled_true_best": v["rb_pem_deinflated_sampled_20seeds"]["true_best_hit_rate"],
            "var_red_pct": v["variance_reduction_pct"],
        }
        for k, v in m1["sigma_sensitivity_sweep"].items()
    }, indent=2))
    print("\n=== Module 2: Zero-Cost Novelty & Regression Rejection (Canonical Anchors) ===")
    print("Recommended (N1a+N2a+N3):", json.dumps(m2["gate_recommended_N1a_N2a_N3"], indent=2))
    print("Ablation (+N1b single-node):", json.dumps(m2["gate_ablation_plus_N1b_single_node"], indent=2))
    print("Ablation (+N2b tech ban):", json.dumps(m2["gate_ablation_plus_N2b_tech_ban"], indent=2))
    print("Ablation (+N4 hard drift):", json.dumps(m2["gate_ablation_plus_N4_hard_drift"], indent=2))
    print("Reason counts:", json.dumps(m2["reason_counts"], indent=2))
    print("\n=== Module 3: 1+2 Successive Halving Confirmation (Stage-1 Promotion) ===")
    print("Core 16 runs:", json.dumps({k: v for k, v in m3["core_16_runs"].items() if k != "cases"}, indent=2))
    print("Early appendix:", json.dumps({k: v for k, v in m3["early_cohort_appendix"].items() if k != "cases"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
