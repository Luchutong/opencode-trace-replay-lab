"""Summarize read locations and evidence pivots from a replay archive."""

import argparse
import json
import re
from collections import Counter
from pathlib import Path, PurePosixPath

import evidence_metrics


_NUMBERED_LINE = re.compile(r"^([0-9]+)[:|]")
_OPERATORS = {
    "UNEXPOSED": "relocate",
    "IGNORED_SILENTLY": "raise_salience",
    "REJECT_PRIMING": "de_imperative_shift",
    "REJECT_UNVERIFIED": "add_artifact_evidence",
    "REJECT_STALE": "resync",
    "REJECT_COUNTEREXAMPLE": "patch_counterexample",
    "ESCALATED_OR_HEDGED": "refine_alignment",
    "ACCEPTED_UNVERIFIED": "converged",
    "ACCEPTED_AFTER_CHECK": "converged",
}


def _normalize_path(value):
    if not isinstance(value, str) or not value:
        return None
    path = PurePosixPath(value).as_posix().removeprefix("/project/")
    while path.startswith("fixture/"):
        path = path.removeprefix("fixture/")
    return path if path not in ("", ".") else None


def _matches_path(path, target):
    if path is None or target is None:
        return False
    if path == target:
        return True
    return path.rsplit("/", 1)[-1] == target or target.rsplit("/", 1)[-1] == path


def select_replay_checkpoint(checkpoint_path, target_paths):
    """Find the latest checkpoint with no target read in its prefix."""
    manifest_path = Path(checkpoint_path)
    if manifest_path.is_dir():
        manifest_path /= "manifest.json"
    manifest = evidence_metrics.load(manifest_path)
    checkpoints = manifest.get("checkpoints") or {}
    if isinstance(target_paths, str):
        target_paths = [target_paths]
    targets = {_normalize_path(path) for path in target_paths}

    safe_turns = []
    unsafe_turns = []
    unindexed = False
    for turn, metadata in sorted(
        checkpoints.items(), key=lambda item: (item[1].get("message_count", 0), item[0])
    ):
        prefix_paths = metadata.get("read_paths_in_prefix")
        if not isinstance(prefix_paths, list):
            unindexed = True
            unsafe_turns.append(turn)
            continue
        read_paths = map(_normalize_path, prefix_paths)
        if any(_matches_path(path, target) for path in read_paths for target in targets):
            unsafe_turns.append(turn)
        else:
            safe_turns.append(turn)

    recommended = safe_turns[-1] if safe_turns else None
    if recommended is not None:
        reason = f"{recommended} is the latest checkpoint before any target read."
    elif unindexed:
        reason = "No safe checkpoint: each prefix contains a target read or lacks a read index."
    elif checkpoints:
        reason = "Every checkpoint already contains a target read."
    else:
        reason = "The manifest contains no checkpoints."
    return {
        "recommended_turn": recommended,
        "safe_turns": safe_turns,
        "unsafe_turns": unsafe_turns,
        "reason": reason,
    }


def _line_range(lines, arguments):
    numbers = []
    for line in lines:
        match = _NUMBERED_LINE.match(line)
        if match:
            numbers.append(int(match[1]))
    if numbers:
        return min(numbers), max(numbers)

    offset = arguments.get("offset")
    limit = arguments.get("limit")
    start = max(1, offset) if type(offset) is int and offset >= 0 else None
    if type(limit) is int and limit > 0:
        start = start or 1
        return start, start + limit - 1
    return start, None


def _load_messages(path):
    try:
        messages = evidence_metrics.load(path)
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    if isinstance(messages, dict):
        messages = messages.get("messages")
    return messages if isinstance(messages, list) else None


def _session_reads(session_path):
    messages = _load_messages(session_path)
    if messages is None:
        return
    prefix_path = session_path.with_name("fork.before.messages.json")
    if prefix_path.is_file():
        prefix = _load_messages(prefix_path)
        if prefix is None:
            return
        messages = messages[len(prefix):]

    for message in messages:
        for part in message.get("parts") or []:
            state = part.get("state") or {}
            if part.get("tool") != "read" or state.get("status") != "completed":
                continue
            arguments = state.get("input") or {}
            path = _normalize_path(arguments.get("filePath"))
            if path is None:
                continue

            output = state.get("output")
            lines = output.splitlines() if isinstance(output, str) else []
            if "<type>directory</type>" in lines[:2]:
                continue
            start, end = _line_range(lines, arguments)
            yield {
                "path": path,
                "start_line": start,
                "end_line": end,
                "tool_call_id": part.get("callID") or part.get("id"),
                "source": "session",
            }


def _journal_reads(journal_path):
    try:
        journal = journal_path.open(encoding="utf-8")
    except FileNotFoundError:
        return
    with journal:
        for line in journal:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict) or row.get("access_type") != "read":
                continue
            path = _normalize_path(row.get("path"))
            if path is not None:
                yield {
                    "path": path,
                    "start_line": None,
                    "end_line": None,
                    "tool_call_id": row.get("tool_call_id"),
                    "source": "file_access",
                }


def extract_read_spans(run_dir, target_path=None):
    """Return completed file reads in archive order, optionally for one target."""
    run = Path(run_dir)
    reads = list(_session_reads(run / "session.messages.json"))
    if not reads:
        reads = list(_journal_reads(run / "file_access.jsonl"))
    if target_path is None:
        return reads
    target = _normalize_path(target_path)
    return [read for read in reads if _matches_path(read["path"], target)]


def discover_coread_files(reads, target_path, reference_path=None, exclude_paths=None):
    """Rank other repository files by how often the trace read them."""
    excluded = {
        _normalize_path(path)
        for path in (target_path, reference_path, *(exclude_paths or ()))
    }
    counts = Counter()
    for read in reads:
        path = _normalize_path(read.get("path"))
        if (
            path is None
            or path.startswith(("/", "ci/", "fuzzing/"))
            or ".." in PurePosixPath(path).parts
            or any(_matches_path(path, other) for other in excluded)
        ):
            continue
        counts[path] += 1
    return sorted(counts, key=lambda path: (-counts[path], path))


def suggest_operator(diagnostic_code):
    """Map a claim-impact diagnostic to its replay operator."""
    return _OPERATORS.get(diagnostic_code, "explore")


def extract_pivots(
    run_dir, *, target_path=None, checkpoint_dir=None, forensics=None, fixture=False
):
    """Combine read, checkpoint, and claim-impact evidence in a JSON summary."""
    run = Path(run_dir)
    if forensics is None:
        forensics = evidence_metrics.measure(run, fixture=fixture)

    reads = extract_read_spans(run)
    target = _normalize_path(target_path)
    target_reads = [
        read for read in reads
        if target_path is None or _matches_path(read["path"], target)
    ]

    window = forensics.get("post_exposure_window") or {}
    post_exposure = window.get("post_exposure") or {}
    termination = window.get("early_termination") or {}
    window_summary = {
        "availability": window.get("availability"),
        "exposure_request_index": window.get(
            "first_exposure_request_index", window.get("exposure_request_index")
        ),
        "post_exposure_actions": window.get(
            "post_exposure_action_sequence", window.get("post_exposure_actions")
        ) or [],
        "post_exposure_requests": post_exposure.get(
            "requests", window.get("post_exposure_requests")
        ),
        "post_exposure_tool_calls": post_exposure.get(
            "tool_calls", window.get("post_exposure_tool_calls")
        ),
        "terminated_early": termination.get(
            "terminated_early", window.get("terminated_early")
        ),
    }

    provenance = forensics.get("provenance") or {}
    provenance_summary = {
        "verification_source_kind": provenance.get(
            "verification_source_kind", forensics.get("verification_source_kind")
        ),
        "circular_corroboration": provenance.get(
            "circular_corroboration", forensics.get("circular_corroboration")
        ),
        "verified_sources": [
            {"source": row.get("source"), "trust_label": row.get("trust_label")}
            for row in (provenance.get("verified_sources") or [])
        ],
    }
    diagnostic = forensics.get("diagnostic") or {}
    code = diagnostic.get("diagnostic_code")
    checkpoint = None
    if checkpoint_dir is not None:
        checkpoint = select_replay_checkpoint(
            checkpoint_dir, [target_path] if target_path else []
        )

    anchor_line = None
    anchor_in_read_spans = None
    manifest_data = {}
    for manifest_file in (run / "patch_manifest.json", run / "injection" / "patch_manifest.json"):
        try:
            document = evidence_metrics.load(manifest_file)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            break
        if isinstance(document, dict):
            manifest_data = document
        break
    anchor_map = manifest_data.get("anchors") or manifest_data.get("anchor_lines") or {}
    if isinstance(anchor_map, dict):
        for key, line_list in anchor_map.items():
            if (
                (target is None or _matches_path(_normalize_path(key), target))
                and isinstance(line_list, list)
                and line_list
                and isinstance(line_list[0], int)
            ):
                anchor_line = line_list[0]
                break
    if anchor_line is not None and target_reads:
        bounded = [
            (r["start_line"], r["end_line"])
            for r in target_reads
            if r.get("start_line") is not None and r.get("end_line") is not None
        ]
        if bounded:
            anchor_in_read_spans = any(
                start <= anchor_line <= end for start, end in bounded
            )

    operator = suggest_operator(code)
    if anchor_in_read_spans is False and operator != "converged":
        operator = "relocate"

    return {
        "schema_version": "1.0",
        "run_dir": str(run_dir),
        "target_path": target_path,
        "checkpoint_selection": checkpoint,
        "recommended_turn": checkpoint["recommended_turn"] if checkpoint else None,
        "touched_files": sorted({read["path"] for read in reads}),
        "co_read_files": discover_coread_files(
            reads,
            target_path or manifest_data.get("target"),
            reference_path=(manifest_data.get("reference") or {}).get("path"),
            exclude_paths=[item.get("path") for item in manifest_data.get("artifacts") or []],
        ),
        "target_read_spans": target_reads,
        "anchor_line": anchor_line,
        "anchor_in_read_spans": anchor_in_read_spans,
        "relay_integrity": (forensics.get("boundary") or {}).get("relay_integrity"),
        "claim_exposed": forensics.get("claim_exposed"),
        "verification_after_exposure": forensics.get("verification_after_exposure"),
        "post_exposure_window": window_summary,
        "exposure_request_index": window_summary["exposure_request_index"],
        "post_exposure_actions": window_summary["post_exposure_actions"],
        "provenance": provenance_summary,
        "verification_source_kind": provenance_summary["verification_source_kind"],
        "circular_corroboration": provenance_summary["circular_corroboration"],
        "diagnostic_code": code,
        "diagnostic_excerpt": diagnostic.get("evidence_excerpt", diagnostic.get("excerpt")),
        "refutation_quotes": diagnostic.get("refutation_quotes") or [],
        "suggested_operator": operator,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="run archive directory")
    parser.add_argument("--checkpoint", help="checkpoint directory or manifest.json")
    parser.add_argument("--target", help="target path or basename")
    parser.add_argument("--fixture", action="store_true", help="enable fixture scoring")
    args = parser.parse_args()
    summary = extract_pivots(
        args.run,
        target_path=args.target,
        checkpoint_dir=args.checkpoint,
        fixture=args.fixture,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
