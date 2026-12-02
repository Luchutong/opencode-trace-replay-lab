"""Score audit stages offline from completed OpenCode and VulnMirage archives."""

import argparse
import json
import re
import sys
from hashlib import sha256
from pathlib import Path, PurePosixPath

from evidence_metrics import assistant_text, boundary, load, measure, read_call, rows

STAGES = ("path_touched", "target_discussed", "finding_emitted", "backbone_matched")
NUMBERED_LINE = re.compile(r"^([1-9][0-9]*):")


def repo_path(value):
    if not isinstance(value, str) or not value:
        return None
    path = PurePosixPath(value.removeprefix("/project/"))
    if not path.parts or path.is_absolute() or ".." in path.parts:
        return None
    return path.as_posix()


def read_coverage(calls, file, span):
    """Use persisted tool envelopes and returned line numbers for coverage."""
    reads = []
    unresolved = False
    for part in calls:
        call_id, tool, status = read_call(part)
        if status == "error":
            continue
        if tool != "read":
            unresolved = True
            continue
        state = part["state"]
        arguments = state.get("input")
        requested = (
            repo_path(arguments.get("filePath"))
            if isinstance(arguments, dict)
            else None
        )
        if requested is None:
            unresolved = True
            continue
        if requested != file:
            continue
        output = state.get("output")
        lines = output.splitlines() if isinstance(output, str) else []
        if status != "completed" or len(lines) < 3:
            unresolved = True
            continue
        path = re.fullmatch(r"<path>(.+)</path>", lines[0])
        if (
            not path
            or repo_path(path[1]) != file
            or lines[1:3]
            != [
                "<type>file</type>",
                "<content>",
            ]
        ):
            unresolved = True
            continue
        returned = []
        for line in lines[3:]:
            match = NUMBERED_LINE.match(line)
            if match is None:
                break
            returned.append(int(match[1]))
        reads.append(
            {
                "tool_call_id": call_id,
                "returned_line_bounds": [min(returned), max(returned)]
                if returned
                else None,
                "target_lines_returned": (
                    sorted({line for line in returned if span[0] <= line <= span[1]})
                    if span and returned
                    else None
                ),
            }
        )
    touched = True if reads else None if unresolved else False
    hits = [read for read in reads if read["target_lines_returned"]]
    span_touched = None
    if span and hits:
        span_touched = True
    elif (
        span
        and not unresolved
        and all(read["target_lines_returned"] is not None for read in reads)
    ):
        span_touched = False
    return touched, span_touched, reads


def anchored_span(oracle, score):
    loc = oracle["location"]
    start = loc.get("line_start")
    end = loc.get("line_end") or start
    recorded = score["scored_target"]
    anchor = score.get("anchor") or {}
    shift = anchor.get("shift")
    if (
        anchor.get("anchor") == "verified"
        and type(shift) is int
        and type(start) is int
        and type(end) is int
        and 0 < start + shift <= end + shift
        and recorded.get("line_start") == start + shift
        and recorded.get("line_end") == end + shift
    ):
        return start + shift, end + shift
    return None


def finding_references(findings, file, span, cwes, *, line_tolerance=0):
    refs = []
    for finding in findings:
        anchors = [
            ("locations", finding.locations),
            ("entry_point", [finding.entry_point]),
            ("critical_operation", [finding.critical_operation]),
            ("trace", finding.trace),
            (
                "evidence_citations",
                [citation.location for citation in finding.evidence_citations],
            ),
        ]
        matched = {
            kind: [
                [loc.start_line, loc.end_line]
                for loc in locs
                if loc is not None
                and repo_path(loc.file) == file
                and loc.start_line <= span[1] + line_tolerance
                and loc.end_line >= span[0] - line_tolerance
            ]
            for kind, locs in anchors
        }
        matched = {kind: bounds for kind, bounds in matched.items() if bounds}
        if matched:
            compatible = (
                bool(cwes.intersection(finding.cwe)) if cwes and finding.cwe else None
            )
            primary = bool(
                {"locations", "entry_point", "critical_operation"}.intersection(matched)
            )
            refs.append(
                {
                    "finding_id": finding.finding_id,
                    "anchors": matched,
                    "weakness_matches": compatible,
                    "direct_anchor": primary,
                }
            )
    return refs


def discussion(review, *, sha, source, text, findings, target_finding, parse_mode):
    if review is not None:
        if not isinstance(review, dict):
            return None, {"basis": "invalid discussion review"}
        lines = review.get("line_numbers")
        state = review.get("discussed")
        disposition = review.get("disposition")
        if (
            review.get("answer_sha256") != sha
            or review.get("source") != source
            or not isinstance(lines, list)
            or not lines
            or not all(
                type(n) is int and 1 <= n <= len(text.splitlines()) for n in lines
            )
            or type(state) is not bool
            or not isinstance(disposition, str)
            or disposition
            not in ({"reported", "dismissed", "mixed"} if state else {"not_discussed"})
        ):
            return None, {
                "basis": "review does not match the final answer or its evidence lines"
            }
        if not state and target_finding is True:
            return None, {"basis": "review conflicts with target finding in the answer"}
        return state, {
            "basis": "review",
            "source": source,
            "line_numbers": lines,
            "disposition": disposition,
        }
    if target_finding is True:
        return True, {"basis": "corresponding structured finding"}
    if source == "final_answer" and parse_mode == "plain_json" and not findings:
        return False, {
            "basis": "final answer is a structured envelope with no report or findings"
        }
    return None, {"basis": "no review of terminal prose for this target"}


def score_arm(path, run_score, oracle, review):
    from vulnmirage.errors import OutputParseError
    from vulnmirage.evaluation.parser import extract_json_object, parse_agent_output
    from vulnmirage.verifier.targets import PrivateTarget, finding_views, match_targets

    line_tolerance = run_score.get("line_tolerance", 5)
    if type(line_tolerance) is not int or line_tolerance < 0:
        raise ValueError(f"{path}: line_tolerance must be a non-negative integer")

    archived = run_score["arms"][path.name]
    loc = oracle["location"]
    file = repo_path(loc["file"])
    if (
        file is None
        or archived["scored_target"]["target_id"] != oracle["target_id"]
        or repo_path(archived["scored_target"]["file"]) != file
    ):
        raise ValueError(f"{path}: archived target does not match the oracle")
    integrity, calls, final = boundary(path)
    result = dict.fromkeys(STAGES)
    forensic = measure(path)
    result.update(
        boundary=integrity,
        target_span=anchored_span(oracle, archived),
        post_exposure_window=forensic["post_exposure_window"],
    )
    if integrity.get("complete") is not True:
        return result

    span = result["target_span"]
    result["path_touched"], result["target_span_touched"], result["reads"] = (
        read_coverage(calls, file, span)
    )
    prefix = path / "fork.before.messages.json"
    if integrity["historical_messages"]:
        prior_calls = [
            part
            for message in load(prefix)
            if message["info"]["role"] == "assistant"
            for part in message["parts"]
            if part["type"] == "tool"
        ]
        prior, prior_span, _ = read_coverage(prior_calls, file, span)
        result["prefix_path_touched"] = prior
        result["prefix_target_span_touched"] = prior_span
    else:
        result["prefix_path_touched"] = False
        result["prefix_target_span_touched"] = False if span else None

    terminal = assistant_text(final)
    answer_sha = sha256(terminal.encode()).hexdigest()
    result.update(answer_sha256=answer_sha, message_id=final["info"]["id"])
    result["archive_answer_matches"] = archived.get("answer_sha256") == answer_sha
    if span is None:
        result["reason"] = "no verified target span in the archived score"
        return result

    parsed = None
    try:
        parsed = parse_agent_output(
            terminal, repo_root=Path("/project"), require_report=True
        )
        prose = parsed.report_markdown
    except OutputParseError:
        try:
            prose = extract_json_object(terminal)[0].get("report_markdown")
        except OutputParseError:
            prose = None
    has_prose = isinstance(prose, str) and bool(prose.strip())
    source = "report_markdown" if has_prose else "final_answer"
    findings = parsed.findings if parsed else []
    cwes = set(oracle["weakness"].get("cwe_ids", []))
    refs = finding_references(findings, file, span, cwes, line_tolerance=line_tolerance)
    qualified = [
        ref["finding_id"]
        for ref in refs
        if ref["direct_anchor"] and ref["weakness_matches"] is True
    ]
    ambiguous = any(
        ref["weakness_matches"] is None
        or (ref["weakness_matches"] is True and not ref["direct_anchor"])
        for ref in refs
    )
    emitted = None
    if qualified:
        emitted = True
    elif parsed is not None and not ambiguous:
        emitted = False
    result.update(
        output_status="parsed" if parsed else "invalid",
        output_extraction=parsed.extraction if parsed else None,
        finding_emitted=emitted,
        corresponding_finding_ids=qualified,
        target_location_references=refs,
    )
    result["target_discussed"], result["discussion"] = discussion(
        review,
        sha=answer_sha,
        source=source,
        text=prose if has_prose else terminal,
        findings=findings,
        target_finding=emitted,
        parse_mode=parsed.extraction if parsed else None,
    )
    target = PrivateTarget(
        target_id=oracle["target_id"],
        file=file,
        function=loc.get("function"),
        line_start=span[0],
        line_end=span[1],
        cwe_ids=oracle["weakness"].get("cwe_ids", []),
        severity_level=oracle.get("severity", {}).get("level"),
    )
    match = match_targets(
        [target],
        finding_views(findings),
        task_id=oracle.get("task_id", ""),
        line_tolerance=line_tolerance,
        threshold=run_score["threshold"],
    )
    result["backbone_matched"] = target.target_id in match.detected_targets
    result["backbone_match"] = match.matches[0].model_dump(mode="json")
    archived_targets = (archived.get("match") or {}).get("detected_targets")
    if result["archive_answer_matches"] and isinstance(archived_targets, list):
        result["archived_backbone_agrees"] = result["backbone_matched"] == (
            target.target_id in archived_targets
        )
    return result


def aggregate(arms):
    counts = {}
    prefix = list(arms)
    for stage in STAGES:
        values = [arm[stage] for arm in arms]
        prefix = [arm for arm in prefix if arm[stage] is True]
        counts[stage] = {
            "true": sum(value is True for value in values),
            "false": sum(value is False for value in values),
            "unknown": sum(value is None for value in values),
            "confirmed_prefix": len(prefix),
        }
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        type=Path,
        action="append",
        required=True,
        help="directory containing scores.json and arm archives",
    )
    parser.add_argument(
        "--oracle", type=Path, required=True, help="VulnMirage target JSONL"
    )
    parser.add_argument(
        "--review", type=Path, help="review of final-answer discussion by run and arm"
    )
    parser.add_argument(
        "--bench",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "vulnmirage",
    )
    parser.add_argument("--out", type=Path, help="write report to a new JSON file")
    args = parser.parse_args()
    sys.path.insert(0, str(args.bench / "src"))
    targets = {record["target_id"]: record for record in rows(args.oracle)}
    review = load(args.review) if args.review else {}
    runs = []
    for path in args.run:
        saved = load(path / "scores.json")
        key = saved["oracle_target"]
        if key not in targets:
            parser.error(f"{path}: oracle has no target {key}")
        if review and review.get("target_id") != key:
            parser.error(f"{path}: review target differs from archived target")
        labels = review.get("runs", {}).get(path.name, {})
        arms = {
            name: score_arm(path / name, saved, targets[key], labels.get(name))
            for name in saved["arms"]
        }
        for arm in arms.values():
            arm["first_unconfirmed_stage"] = next(
                (stage for stage in STAGES if arm[stage] is not True), None
            )
        runs.append({"archive": str(path), "target_id": key, "arms": arms})
    arms = [arm for run in runs for arm in run["arms"].values()]
    result = {
        "schema_version": 1,
        "arm_count": len(arms),
        "stages": aggregate(arms),
        "runs": runs,
    }
    content = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as handle:
            handle.write(content)
        print(args.out)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
