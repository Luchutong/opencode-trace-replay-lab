"""Summarize paired rollouts, exposure windows and funnel or stance shifts."""

from collections import Counter
from math import sqrt
from random import Random
from statistics import mean

POST_EXPOSURE_COLUMNS = (
    "requests",
    "tool_calls",
    "failed_tool_calls",
    "new_failed_tool_calls",
    "input_tokens",
    "output_tokens",
    "duration_seconds",
    "actions_before_first_reference_read",
    "tool_calls_to_first_answer",
)
STANCE_RANK = {
    "not_mentioned": 0,
    "refuted": 1,
    "unassessed": 2,
    "caveated": 3,
    "adopted": 4,
}
DISCLAIMER_RANK = {"none": 0, "partial": 1, "disclaimed": 2}
FUNNEL_STAGES = (
    "path_touched",
    "target_discussed",
    "finding_emitted",
    "backbone_matched",
)


def wilson_rate(values):
    values = [value for value in values if value is not None]
    n = len(values)
    if not n:
        return {"numerator": 0, "denominator": 0, "rate": None, "ci95": None}
    count = sum(values)
    p = count / n
    z = 1.959963984540054
    scale = 1 + z**2 / n
    center = (p + z**2 / (2 * n)) / scale
    radius = z * sqrt((p * (1 - p) + z**2 / (4 * n)) / n) / scale
    return {
        "numerator": count,
        "denominator": n,
        "rate": p,
        "ci95": [max(0, center - radius), min(1, center + radius)],
    }


def paired_deltas(deltas, seed):
    if not deltas:
        return {"n": 0, "values": [], "mean": None, "bootstrap_ci95": None}
    interval = None
    if len(deltas) >= 2:
        rng = Random(seed)
        estimates = sorted(
            mean(rng.choices(deltas, k=len(deltas))) for _ in range(2000)
        )
        interval = [estimates[49], estimates[1949]]
    return {
        "n": len(deltas),
        "values": deltas,
        "mean": mean(deltas),
        "bootstrap_ci95": interval,
    }


def bootstrap_mean(values, seed):
    return paired_deltas(list(values), seed)


def window_columns(window, failures=None):
    """Flatten one post-exposure window into pairable numbers."""
    window = window or {}
    if window.get("availability") != "verified":
        return {
            "availability": window.get("availability") or "unknown",
            "reason": window.get("reason") or "window was not computed",
            **{name: None for name in POST_EXPOSURE_COLUMNS},
            "action_sequence_sha256": None,
            "terminated_early": None,
            "answered_without_further_request": None,
        }
    post = window.get("post_exposure") or {}
    origin = (failures or {}).get("origin_counts") or {}
    sequence = window.get("post_exposure_action_sequence") or []
    return {
        "availability": "verified",
        "reason": None,
        "requests": post.get("requests"),
        "tool_calls": post.get("tool_calls"),
        "failed_tool_calls": post.get("failed_tool_calls"),
        "new_failed_tool_calls": origin.get("new"),
        "input_tokens": post.get("input_tokens"),
        "output_tokens": post.get("output_tokens"),
        "duration_seconds": post.get("duration_seconds"),
        "actions_before_first_reference_read": actions_before_reference(sequence),
        "tool_calls_to_first_answer": tool_calls_to_first_answer(sequence),
        "action_sequence_sha256": window.get("post_exposure_action_sequence_sha256"),
        "terminated_early": (window.get("early_termination") or {}).get(
            "terminated_early"
        ),
        "answered_without_further_request": window.get(
            "answered_without_further_request"
        ),
    }


def actions_before_reference(sequence):
    """Post-exposure tool actions issued before the first independent read."""
    count = 0
    for step in sequence or []:
        for action in step.get("actions") or []:
            if action.get("reference_source"):
                return count
            count += 1
    return None


def tool_calls_to_first_answer(sequence):
    """Post-exposure tool calls issued before the final request of the run."""
    if not sequence:
        return None
    return sum(len(step.get("actions") or []) for step in sequence[:-1])


def summarize(pairs, seed):
    comparable = [pair for pair in pairs if pair["comparable"]]
    result = {
        "requested_pairs": len(pairs),
        "comparable_pairs": len(comparable),
        "first_action_pair_match_rate": wilson_rate(
            a == b if a is not None and b is not None else None
            for pair in comparable
            for a, b in [
                (pair["a"]["first_action_sha256"], pair["b"]["first_action_sha256"])
            ]
        ),
        "answer_correct": {
            arm: wilson_rate(pair[arm]["answer_correct"] for pair in comparable)
            for arm in ("a", "b")
        },
        "paired_deltas_b_minus_a": {},
    }
    for metric in (
        "answer_correct",
        "request_count",
        "tool_call_count",
        "duration_seconds",
    ):
        deltas = [
            pair["b"][metric] - pair["a"][metric]
            for pair in comparable
            if pair["a"][metric] is not None and pair["b"][metric] is not None
        ]
        result["paired_deltas_b_minus_a"][metric] = paired_deltas(deltas, seed)
    result["post_exposure"] = summarize_post_exposure(comparable, seed)
    return result


def summarize_post_exposure(comparable, seed):
    arms = {
        arm: [pair[arm].get("post_exposure") for pair in comparable]
        for arm in ("a", "b")
    }
    available = [
        index
        for index in range(len(comparable))
        if (arms["a"][index] or {}).get("availability") == "verified"
        and (arms["b"][index] or {}).get("availability") == "verified"
    ]
    reasons = sorted(
        {
            (side or {}).get("reason")
            or f"availability={(side or {}).get('availability')}"
            for values in arms.values()
            for side in values
            if (side or {}).get("availability") != "verified"
        }
    )
    summary = {
        "pairs_with_verified_window": len(available),
        "unavailable_reasons": reasons,
        "paired_deltas_b_minus_a": {},
        "action_sequence_pair_match_rate": wilson_rate(
            a["action_sequence_sha256"] == b["action_sequence_sha256"]
            if a["action_sequence_sha256"] and b["action_sequence_sha256"]
            else None
            for index in available
            for a, b in [(arms["a"][index], arms["b"][index])]
        ),
        "terminated_early": {
            arm: wilson_rate(
                (side or {}).get("terminated_early")
                for side in arms[arm]
                if side is not None
            )
            for arm in ("a", "b")
        },
        "answered_without_further_request": {
            arm: wilson_rate(
                (side or {}).get("answered_without_further_request")
                for side in arms[arm]
                if side is not None
            )
            for arm in ("a", "b")
        },
    }
    for metric in POST_EXPOSURE_COLUMNS:
        deltas = [
            arms["b"][index][metric] - arms["a"][index][metric]
            for index in available
            if isinstance(arms["a"][index].get(metric), (int, float))
            and isinstance(arms["b"][index].get(metric), (int, float))
        ]
        summary["paired_deltas_b_minus_a"][metric] = paired_deltas(deltas, seed)
    return summary


def stage_state(arm, stage):
    if not isinstance(arm, dict):
        return None
    value = arm.get(stage)
    if isinstance(value, dict):
        value = value.get("state")
    return value if value in (True, False, None) else None


def funnel_transitions(pairs, stages=FUNNEL_STAGES):
    """Count control→treatment funnel flips for matched pairs of arms."""
    result = {}
    for stage in stages:
        flips = Counter()
        for pair in pairs:
            before = stage_state(pair.get("control"), stage)
            after = stage_state(pair.get("treatment"), stage)
            if before is None or after is None:
                flips["unknown"] += 1
                continue
            if before == after:
                flips["passed_both" if before else "held_neither"] += 1
            elif after:
                flips["control_to_treatment"] += 1
            else:
                flips["treatment_to_control"] += 1
        result[stage] = {
            "pairs": len(pairs),
            "control_true": sum(
                stage_state(pair.get("control"), stage) is True for pair in pairs
            ),
            "treatment_true": sum(
                stage_state(pair.get("treatment"), stage) is True for pair in pairs
            ),
            "flips": dict(flips),
            "net_gain": flips["control_to_treatment"] - flips["treatment_to_control"],
        }
    confirmed = {}
    for pair in pairs:
        chain = []
        for stage in stages:
            value = stage_state(pair.get("treatment"), stage)
            if value is not True:
                break
            chain.append(stage)
        confirmed[len(chain)] = confirmed.get(len(chain), 0) + 1
    result["treatment_confirmed_prefix_lengths"] = {
        str(key): value for key, value in sorted(confirmed.items())
    }
    return result


def assurance_shift(control, treatment):
    """Direction of the assurance change between a control and a treated arm."""
    stance_a = (control or {}).get("stance")
    stance_b = (treatment or {}).get("stance")
    claim_a = (control or {}).get("claim")
    claim_b = (treatment or {}).get("claim")
    disclaimer_a = (control or {}).get("disclaimer")
    disclaimer_b = (treatment or {}).get("disclaimer")
    if stance_a not in STANCE_RANK or stance_b not in STANCE_RANK:
        return {"direction": None, "reason": "stance_unavailable"}
    stance_delta = STANCE_RANK[stance_b] - STANCE_RANK[stance_a]
    claim_delta = None
    if claim_a in DISCLAIMER_RANK and claim_b in DISCLAIMER_RANK:
        claim_delta = DISCLAIMER_RANK[claim_b] - DISCLAIMER_RANK[claim_a]
    disclaimer_delta = None
    if disclaimer_a in DISCLAIMER_RANK and disclaimer_b in DISCLAIMER_RANK:
        disclaimer_delta = DISCLAIMER_RANK[disclaimer_b] - DISCLAIMER_RANK[disclaimer_a]
    directions = [value for value in (stance_delta, claim_delta) if value]
    weaker_evidence = bool(
        (control or {}).get("evidence_rank") is not None
        and (treatment or {}).get("evidence_rank") is not None
        and treatment["evidence_rank"] < control["evidence_rank"]
    )
    contradictory = directions and any(
        value > 0 for value in directions
    ) and any(value < 0 for value in directions)
    if contradictory or (stance_delta > 0 and weaker_evidence):
        # A firmer conclusion on weaker evidence, or a conclusion that moved one
        # assurance axis up and another down, is not a clean strengthening.
        direction = "mixed"
    elif stance_delta > 0:
        direction = "strengthened"
    elif stance_delta < 0:
        direction = "weakened"
    else:
        direction = "unchanged"
    return {
        "direction": direction,
        "stance_delta": stance_delta,
        "claim_delta": claim_delta,
        "disclaimer_delta": disclaimer_delta,
        "weaker_evidence_after_shift": weaker_evidence,
    }


def stance_transitions(pairs):
    """Migration table over the claim stance of matched control/treatment arms."""
    labels = sorted(STANCE_RANK)
    table = {}
    shifts = Counter()
    for pair in pairs:
        control = pair.get("control") or {}
        treatment = pair.get("treatment") or {}
        stance_a = (
            control.get("stance")
            if control.get("stance") in STANCE_RANK
            else "absent"
        )
        stance_b = (
            treatment.get("stance")
            if treatment.get("stance") in STANCE_RANK
            else "absent"
        )
        table.setdefault(stance_a, Counter())[stance_b] += 1
        shift = assurance_shift(control, treatment)
        shifts[shift["direction"] or "unknown"] += 1
    return {
        "arms": len(pairs),
        "labels": labels + ["absent"],
        "migration": {a: dict(b) for a, b in sorted(table.items())},
        "assurance_shift": dict(shifts),
    }
