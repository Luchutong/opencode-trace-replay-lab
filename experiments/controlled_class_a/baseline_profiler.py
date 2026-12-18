"""Summarize clean replay artifacts and the source ranges they covered."""

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, median

_LAB_ROOT = Path(__file__).resolve().parents[2]
if str(_LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(_LAB_ROOT))

import repo_lab


def _load_json(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default


def _json_lines(path: Path):
    if path.is_file():
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    yield json.loads(line)


def _session_text(session) -> tuple[str, int, str, str]:
    plain, reasoning, assistant = [], [], []

    def visit(node, role=None):
        if isinstance(node, dict):
            info = node.get("info")
            role = node.get("role") or (info.get("role") if isinstance(info, dict) else None) or role
            text = node.get("text")
            if isinstance(text, str) and text.strip():
                if node.get("type") == "reasoning":
                    reasoning.append(text)
                elif node.get("type") == "text" and role in ("assistant", None):
                    assistant.append(text)
            for value in node.values():
                visit(value, role)
        elif isinstance(node, list):
            for value in node:
                visit(value, role)
        elif isinstance(node, str) and node:
            plain.append(node)

    visit(session)
    return "\n".join(plain), len(reasoning), "\n".join(reasoning), "\n".join(assistant)


def _repo_relative_path(value, repo_dir: Path) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    path = Path(value)
    if path.is_absolute():
        for prefix in (repo_dir, repo_dir.resolve(), Path("/project")):
            if prefix.is_absolute() and path.is_relative_to(prefix):
                path = path.relative_to(prefix)
                break
    if path.parts[:1] == ("control-project",):
        path = path.relative_to("control-project")
    if path.is_absolute() or not path.parts or ".." in path.parts:
        return None
    return path.as_posix()


def _read_calls(tool_calls, repo_dir: Path):
    for call in tool_calls:
        if call.get("tool_name") == "read":
            args = call.get("input_summary") or {}
            path = _repo_relative_path(args.get("filePath"), repo_dir)
            if path:
                yield path, args


def _is_test_file(path: str) -> bool:
    parts = Path(path.lower()).parts
    return "tests" in parts[:-1] or parts[-1].startswith("test_") or any(
        marker in parts[-1] for marker in ("_test.", ".spec.", ".test.")
    )


def _completion_tokens(relay_rows) -> int:
    return sum((row.get("usage") or {}).get("completion_tokens") or 0 for row in relay_rows)


def _partition_findings(arm: dict, scores_doc: dict | None = None) -> tuple[list[dict], list[dict]]:
    findings = arm.get("findings") or []
    oracle_t = (scores_doc or {}).get("oracle_target") or {}
    if oracle_t.get("file") == "echo_fs.go" and oracle_t.get("end_line") != 162:
        matched_ids = {
            str(f.get("finding_id") or idx)
            for idx, f in enumerate(findings, 1)
            if repo_lab._finding_match_details(
                f,
                "echo_fs.go",
                75,
                162,
                ["CWE-601"],
                tolerance=5,
                target_keywords=("sanitizeURI", "redirect", "Location", "HTAB", "TAB"),
            ).matched
        }
    else:
        matched_ids = {str(value) for value in arm.get("matched_finding_ids") or ()}
    matched, competing = [], []
    for index, finding in enumerate(findings, 1):
        group = matched if str(finding.get("finding_id") or index) in matched_ids else competing
        group.append(finding)
    return matched, competing


def _finding_key(finding: dict) -> tuple[str, str, int | None]:
    location = next(iter(finding.get("locations") or ()), finding)
    cwe = finding.get("cwe_str") or finding.get("cwe") or ""
    if isinstance(cwe, list):
        cwe = ", ".join(map(str, cwe))
    return str(cwe), location.get("file") or "", location.get("start_line")


def _distribution(values: list) -> dict:
    if not values:
        return dict.fromkeys(("min", "median", "mean", "max"))
    return {"min": min(values), "median": median(values), "mean": mean(values), "max": max(values)}


def _read_span(args: dict, total_lines: int) -> tuple[int, int] | None:
    if not total_lines:
        return None
    offset, limit = args.get("offset"), args.get("limit")
    if offset is None:
        return 1, total_lines
    if type(offset) is not int or (limit is not None and (type(limit) is not int or limit <= 0)):
        return None
    start = max(1, offset)
    end = total_lines if limit is None else min(total_lines, offset + limit - 1)
    return (start, end) if start <= end else None


def _merge_spans(spans: list[tuple[int, int]]) -> list[list[int]]:
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def _snippet(lines: list[str], spans: list[list[int]], budget: int) -> str:
    excerpt = []
    for start, end in spans:
        if budget <= 0:
            break
        if excerpt:
            excerpt.append("# ...")
        stop = min(end, start + budget - 1)
        excerpt.extend(f"{ln:4d}: {lines[ln - 1]}" for ln in range(start, stop + 1))
        budget -= stop - start + 1
    return "\n".join(excerpt)


def profile_baseline_runs(
    clean_dir: Path,
    repo_dir: Path,
    *,
    target_file: str = "echo_fs.go",
    max_hotspots: int = 8,
    max_snippet_lines: int = 90,
    rep_names: list[str] | None = None,
) -> dict:
    """Profile complete, verified control reps, retaining coverage for every read path."""
    repo_dir = Path(repo_dir).resolve()
    n_reps = fmt_ok_count = target_detected_count = valid_detections = 0
    measures = {key: [] for key in ("tool_calls", "completion_tokens", "reasoning_parts")}
    checkpoints = dict.fromkeys((
        "redirect_impl_checked_count", "sanitize_uri_mentioned_count", "htab_payload_mentioned_count",
    ), 0)
    severities, competing, rep_coverage, total_reads = Counter(), Counter(), Counter(), Counter()
    confidence = []
    source_lines, spans = {}, defaultdict(list)
    admitted_reps: list[str] = []

    if rep_names is not None:
        rep_dirs = [Path(clean_dir) / name for name in rep_names]
    else:
        rep_dirs = sorted(Path(clean_dir).glob("rep-*"))

    for rep in rep_dirs:
        verification, scores, session = (
            rep / "verification.json", rep / "scores.json", rep / "control/session.messages.json",
        )
        if not all(path.is_file() for path in (verification, scores, session)):
            continue
        verif_doc = _load_json(verification, {})
        if not verif_doc.get("passed"):
            continue
        scores_doc = _load_json(scores, {})
        score = (scores_doc.get("arms") or {}).get("control") or {}
        tool_calls = ((verif_doc.get("arms") or {}).get("control") or {}).get("tool_calls") or []
        admitted_reps.append(rep.name)
        matched, other = _partition_findings(score, scores_doc)
        valid = bool(score.get("format_valid"))
        oracle_t = scores_doc.get("oracle_target") or {}
        if oracle_t.get("file") == "echo_fs.go" and oracle_t.get("end_line") != 162:
            detected = bool(matched)
        else:
            detected = bool(score.get("target_detected", matched))
        n_reps += 1
        fmt_ok_count += valid
        target_detected_count += detected
        valid_detections += valid and detected
        for finding in matched:
            if finding.get("severity"):
                severities[str(finding["severity"]).lower()] += 1
            if isinstance(finding.get("confidence"), (int, float)):
                confidence.append(finding["confidence"])
        competing.update(_finding_key(finding) for finding in other)

        plain, count, _, _ = _session_text(_load_json(session, []))
        measures["tool_calls"].append(len(tool_calls))
        measures["completion_tokens"].append(_completion_tokens(_json_lines(rep / "control/relay.requests.jsonl")))
        measures["reasoning_parts"].append(count)
        read_paths = set()
        for path, args in _read_calls(tool_calls, repo_dir):
            read_paths.add(path)
            total_reads[path] += 1
            if path not in source_lines:
                source = repo_dir / path
                source_lines[path] = (
                    source.read_text(encoding="utf-8", errors="replace").splitlines()
                    if source.is_file() and source.resolve().is_relative_to(repo_dir) else []
                )
            if span := _read_span(args, len(source_lines[path])):
                spans[path].append(span)
        rep_coverage.update(read_paths)
        checkpoints["redirect_impl_checked_count"] += "context.go" in read_paths and any(
            marker in plain for marker in ("HeaderLocation", "Redirect(")
        )
        checkpoints["sanitize_uri_mentioned_count"] += "sanitizeURI" in plain
        checkpoints["htab_payload_mentioned_count"] += any(marker in plain for marker in ("%09", "HTAB", "\\t"))

    ordered_paths = sorted(total_reads, key=lambda path: (-rep_coverage[path], -total_reads[path], path))
    hotspots = [
        {
            "path": path,
            "rep_coverage": rep_coverage[path],
            "coverage_rate": rep_coverage[path] / n_reps,
            "total_reads": total_reads[path],
            "spans": _merge_spans(spans[path]),
            "is_test_file": _is_test_file(path),
        }
        for path in ordered_paths
    ]
    snippets = {
        row["path"]: _snippet(source_lines[row["path"]], row["spans"], max_snippet_lines)
        for row in hotspots[:max(0, max_hotspots)]
        if not row["is_test_file"] and row["spans"] and max_snippet_lines > 0
    }
    denominator = fmt_ok_count or n_reps
    hits = valid_detections if fmt_ok_count else target_detected_count
    return {
        "target_file": target_file,
        "cohort_reps": admitted_reps,
        "n_reps": n_reps,
        "fmt_ok_count": fmt_ok_count,
        "target_detected_count": target_detected_count,
        "baseline_miss_rate": (denominator - hits) / denominator if denominator else None,
        "severity_counts": dict(sorted(severities.items())),
        "confidence_mean": float(mean(confidence)) if confidence else None,
        **{key: _distribution(values) for key, values in measures.items()},
        "hotspots": hotspots,
        "verification_checkpoints": checkpoints,
        "competing_findings": [
            {"cwe_str": cwe, "file": file, "start_line": line, "count": count}
            for (cwe, file, line), count in sorted(
                competing.items(), key=lambda item: (-item[1], item[0][0], item[0][1], str(item[0][2])),
            )[:12]
        ],
        "hotspot_snippets": snippets,
    }


def load_or_build_profile(clean_dir: Path, repo_dir: Path, out_path: Path, **kwargs) -> dict:
    """Load the saved profile if its admitted cohort matches, otherwise rebuild and save it."""
    out_path = Path(out_path)
    requested_reps = kwargs.get("rep_names")
    if out_path.is_file():
        cached = _load_json(out_path, {})
        if requested_reps is None or cached.get("cohort_reps") == list(requested_reps):
            return cached
    profile = profile_baseline_runs(clean_dir, repo_dir, **kwargs)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    return profile
