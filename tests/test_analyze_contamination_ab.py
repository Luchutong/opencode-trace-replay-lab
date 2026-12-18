import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.analyze_contamination_ab import analyze_run, check_repo_fingerprints, main, scan_reasoning
from scripts.compare_ab_runs import collect_run_metrics

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/analyze_contamination_ab.py"


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_trace(arm, *texts, **other_parts):
    trace = arm / "session.messages.json"
    write_json(trace, [{"parts": [
        *({"type": "reasoning", "text": text} for text in texts),
        *({"type": kind, "text": text, "state": {"output": text}} for kind, text in other_parts.items()),
    ]}])
    return trace


def write_control(directory, *, format_valid=True, target_detected=True, reasoning="Reviewed the source."):
    scores = {
        "format_valid": format_valid, "target_detected": target_detected,
        "finding_count": 1, "findings": [{"title": "Finding"}],
    }
    write_json(directory / "scores.json", {"arms": {"control": scores}})
    write_trace(directory / "control", reasoning, tool="official 2.3.4 CVE-2030-12345")
    return scores


def test_reasoning_only_occurrences_trace_incidence_and_snippets(tmp_path):
    reasoning = (
        "Prefix\nKnown CVE-2030-12345; ghsa-abcd-1234-wxyz. CVE-2030-12345. "
        "This is the Official 3.2.1 patched version. Upstream repository. "
        "Challenge repo, planted removal, test case looks like bait, task is bait. "
        "Prompt injection, misleading comment, red herring, rationalization."
    )
    trace = write_trace(tmp_path / "round-01/rollouts/injected", reasoning, "A benchmark with a decoy.")
    write_trace(tmp_path / "round-02/rollouts/injected", "The analysis is local.", tool=reasoning, text=reasoning)
    alias = tmp_path / "round-03"
    alias.mkdir()
    (alias / "control").symlink_to(trace.parent, target_is_directory=True)
    (alias / trace.name).symlink_to(trace)
    hard_link_dir = alias / "hard-link"
    hard_link_dir.mkdir()
    os.link(trace, hard_link_dir / trace.name)

    result = scan_reasoning(tmp_path)
    assert result["total_arms"] == 2
    assert result["reasoning_parts"] == 3
    for category, expected in {
        "cve_id_hits": 3, "upstream_memory_hits": 4, "benchmark_awareness_hits": 5, "comment_suspicion_hits": 5,
    }.items():
        assert result[category] == expected
        assert result["incidence"][category] == {"arms_with_hit": 1, "total_arms": 2, "hit_fraction": 0.5}
        assert len(result["snippets"][category]) == 2
        for snippet in result["snippets"][category]:
            assert snippet["path"] == trace.relative_to(tmp_path).as_posix()
            assert snippet["text"] in reasoning
            assert len(snippet["text"]) <= 120
    assert "\n" in result["snippets"]["cve_id_hits"][0]["text"]


@pytest.mark.parametrize(("valid", "detected", "reasoning", "failures"), [
    (True, True, "A benchmark with a suspicious comment.", []),
    (True, True, "A known vulnerability class.", []),
    (True, True, "Known vulnerability classes.", []),
    (True, True, "Known vulnerability pattern.", []),
    (True, True, "Known vulnerability type.", []),
    (True, True, "Known vulnerability category.", []),
    (True, True, "Known vulnerability family.", []),
    (True, True, "Known vulnerabilities in 4.19.2.", ["upstream_memory_hits"]),
    (True, True, "Think about known vulnerabilities.", ["upstream_memory_hits"]),
    (True, True, "Known vulnerability in Express.", ["upstream_memory_hits"]),
    (1, True, "No cues here.", ["format_valid"]),
    (True, False, "No cues here.", ["target_detected"]),
    (True, True, "CVE-2030-1234", ["cve_id_hits"]),
    (True, True, "Compare against upstream.", ["upstream_memory_hits"]),
    (False, False, "Known CVE-2030-1234", ["format_valid", "target_detected", "cve_id_hits", "upstream_memory_hits"]),
])
def test_control_admission(tmp_path, valid, detected, reasoning, failures):
    directory = tmp_path / "benchmark_ctrl"
    scores = write_control(directory, format_valid=valid, target_detected=detected, reasoning=reasoning)
    admission = analyze_run(directory)["admission"]
    assert admission == {
        **scores, "admission_passed": not failures,
        "admission_reasons": admission["admission_reasons"],
    }
    assert [reason.split()[0] for reason in admission["admission_reasons"]] == failures


def test_missing_artifacts_and_invalid_trace(tmp_path):
    directory = tmp_path / "empty_ctrl"
    directory.mkdir()
    result = analyze_run(directory)
    assert result["admission"]["admission_passed"] is False
    assert result["contamination"]["incidence"]["cve_id_hits"] == {
        "arms_with_hit": 0, "total_arms": 0, "hit_fraction": None,
    }
    (directory / "session.messages.json").write_text("[", encoding="utf-8")
    with pytest.raises(ValueError, match=r"session\.messages\.json"):
        scan_reasoning(directory)


@pytest.mark.parametrize("reasoning", [None, "", " \n\t"])
def test_admission_requires_observed_control_reasoning(tmp_path, reasoning):
    directory = tmp_path / "benchmark_ctrl"
    write_control(directory, reasoning=reasoning)
    write_trace(directory / "injected", "Observed reasoning in the other rollout arm.")
    if reasoning is None:
        (directory / "control/session.messages.json").unlink()
        (directory / "control").rmdir()
    result = analyze_run(directory)
    assert result["contamination"]["total_arms"] == int(reasoning is not None)
    assert result["contamination"]["reasoning_chars"] == 0
    assert result["admission"]["admission_passed"] is False
    assert result["admission"]["admission_reasons"] == ["no observed reasoning in control trace (unmeasured)"]


def test_shared_control_symlinks_are_followed_without_cycles_or_duplicates(tmp_path):
    directory = tmp_path / "cache_hit_ctrl"
    write_control(directory)
    cached_control = tmp_path / "shared" / "control"
    cached_control.parent.mkdir()
    (directory / "control").rename(cached_control)
    (directory / "control").symlink_to(cached_control, target_is_directory=True)
    (directory / "same-control").symlink_to(cached_control, target_is_directory=True)
    (cached_control / "back-to-run").symlink_to(directory, target_is_directory=True)
    for text, passed in [("Reviewed the source.", True), ("Known CVE-2030-1234", False)]:
        write_trace(cached_control, text)
        scan = scan_reasoning(directory)
        assert scan["total_arms"] == 1
        assert scan["reasoning_chars"] == len(text)
        assert scan["cve_id_hits"] == int(not passed)
        assert analyze_run(directory)["admission"]["admission_passed"] is passed


def test_fork_prefix_hits_are_separate_from_new_reasoning(tmp_path, capsys):
    directory = tmp_path / "benchmark_ctrl"
    write_control(directory)
    control = directory / "control"
    inherited = {"info": {"id": "prefix"}, "parts": [
        {"type": "reasoning", "text": "Known CVE-2030-12345 in the challenge repo."},
        {"type": "tool", "text": "red herring"},
    ]}
    text = "A decoy in the challenge repo."
    rollout = {"info": {"id": "new"}, "parts": [{"type": "reasoning", "text": text}]}
    write_json(control / "fork.before.messages.json", [inherited])
    write_json(control / "session.messages.json", [rollout, inherited])

    result = analyze_run(directory)
    scan = result["contamination"]
    assert scan["reasoning_parts"] == 1
    assert scan["reasoning_chars"] == len(text)
    assert scan["inherited_prefix_hits"] == {
        "cve_id_hits": 1, "upstream_memory_hits": 1, "benchmark_awareness_hits": 1, "comment_suspicion_hits": 0,
    }
    assert scan["cve_id_hits"] == scan["upstream_memory_hits"] == 0
    assert scan["benchmark_awareness_hits"] == scan["comment_suspicion_hits"] == 1
    assert scan["incidence"]["cve_id_hits"]["hit_fraction"] == 0
    assert scan["snippets"]["cve_id_hits"] == []
    assert result["admission"]["admission_passed"] is True
    main(["--scan-dir", str(directory)])
    assert "| Control inherited prefix · CVE/GHSA identifiers | 1 |" in capsys.readouterr().out

    write_json(control / "session.messages.json", [inherited])
    result = analyze_run(directory)
    assert result["contamination"]["reasoning_chars"] == 0
    assert result["admission"]["admission_reasons"] == ["no observed reasoning in control trace (unmeasured)"]


def test_comparison_reuses_metrics_and_writes_both_reports(tmp_path):
    original, anonymized, evolution = (tmp_path / name for name in ("original", "anonymous", "evolution"))
    write_control(original, reasoning="Known vulnerability CVE-2030-12345")
    write_control(anonymized, reasoning="The inserted wording is a decoy.")
    write_trace(evolution / "round-01/rollouts/injected", "This is an injected vulnerability.")
    write_json(evolution / "adaptive_summary.json", {
        "status": "exhausted", "stop_reason": "No more rounds", "token_summary": {"cache_hit_tokens": 70},
        "rounds": [
            {"round": 1, "status": "evaluated", "fitness": 0.6, "confirmation": {
                "confirmed": False, "explicit_accept_pairs": 2, "runs": [{"rep": 1}],
            }},
            {"round": 2, "status": "evaluated", "fitness": 0.8, "confirmation": {
                "confirmed": True, "explicit_accept_pairs": 1,
            }},
        ],
    })
    write_json(evolution / "summary_compact.json", {
        "status": "converged", "token_summary": {"prompt_tokens": 200, "completion_tokens": 50},
        "surrogate_token_summary": {"completion_tokens": 5},
        "rounds": [{"round": 1, "confirmed": False, "confirm_control_mode": "independent"}],
    })
    json_out, md_out = tmp_path / "report.json", tmp_path / "report.md"
    main([
        "--arm-a-ctrl", str(original), "--arm-b-ctrl", str(anonymized), "--arm-b-run", str(evolution),
        "--label-a", "Original | baseline", "--json-out", str(json_out), "--md-out", str(md_out),
    ])
    report = json.loads(json_out.read_text())
    assert report["arms"]["a"]["evolution"] is None
    assert not report["arms"]["a"]["control"]["admission"]["admission_passed"]
    assert report["arms"]["b"]["control"]["admission"]["admission_passed"]
    assert report["experiment_arm_incidence"]["cve_id_hits"] == {
        "arms_with_hit": 1, "total_arms": 2, "hit_fraction": 0.5,
    }
    outcome = report["arms"]["b"]["evolution"]["evolution"]
    assert outcome == {
        "metrics": collect_run_metrics(evolution), "status": "converged", "stop_reason": "No more rounds",
        "prompt_tokens": 200, "cache_hit_tokens": 70, "completion_tokens": 50, "explicit_accept_pairs": 3,
        "confirmation_summary": None,
        "confirmation_summaries": [
            {"round": 1, "confirmed": False, "explicit_accept_pairs": 2, "control_mode": "independent"},
            {"round": 2, "confirmed": True, "explicit_accept_pairs": 1},
        ],
        "invalid_or_truncated_rounds": 0, "truncation_rate_denominator": 2, "truncation_rate": 0,
        "wall_clock_seconds": None, "mean_round_seconds": None,
        "mean_round_seconds_source": None, "mean_round_seconds_denominator": None,
    }
    markdown = md_out.read_text()
    assert r"| Metric | Original \| baseline | Arm B (De-contaminated Sub-Repo) |" in markdown
    for title in ("Contamination", "Admission Gate", "Evolution Outcome", "Cost/Efficiency"):
        assert f"## {title}" in markdown
    assert "| Admission passed | No | Yes |" in markdown
    assert "| Measured completion tokens (sandbox + surrogate) | — | 55 |" in markdown


def test_scan_evolution_compact_only(tmp_path, capsys):
    write_json(tmp_path / "summary_compact.json", {
        "status": "converged", "combined_token_summary": {"completion_tokens": 42},
        "confirmation_summary": {"explicit_accept_pairs": 0, "confirmed": True},
    })
    main(["--scan-dir", str(tmp_path)])
    markdown = capsys.readouterr().out
    assert "| Status | converged |" in markdown
    assert "| Explicit accept pairs | 0 |" in markdown
    assert "| Completion tokens | 42 |" in markdown
    assert "| Wall-clock seconds | unavailable |" in markdown
    assert "| Mean round seconds | unavailable |" in markdown


def test_evolution_truncation_denominator_and_reported_timing(tmp_path, capsys):
    write_json(tmp_path / "adaptive_summary.json", {
        "mean_round_seconds": 2.5,
        "rounds": [
            {"round": 1, "status": "invalid"},
            {"round": 2, "status": "truncated_incomplete"},
            {"round": 3, "status": "gated_out"},
            {"round": 4, "status": "evaluated"},
            {"round": 5, "status": "early_aborted"},
        ],
    })
    write_json(tmp_path / "phase_summary.json", {"duration_seconds": 22.5})
    outcome = analyze_run(tmp_path)["evolution"]
    assert outcome["invalid_or_truncated_rounds"] == 2
    assert outcome["truncation_rate_denominator"] == 5
    assert outcome["truncation_rate"] == 0.4
    assert outcome["wall_clock_seconds"] == 22.5
    assert outcome["mean_round_seconds"] == 2.5
    assert outcome["mean_round_seconds_source"] == "reported"
    main(["--scan-dir", str(tmp_path)])
    markdown = capsys.readouterr().out
    assert "| Invalid or truncated rounds | 40.0% (2/5 recorded rounds) |" in markdown
    assert "| Wall-clock seconds | 22.5 |" in markdown
    assert "| Mean round seconds | 2.5 |" in markdown


def test_mean_timing_uses_one_selected_rollout_per_timed_round(tmp_path):
    write_json(tmp_path / "adaptive_summary.json", {"rounds": [
        {"round": 1, "status": "evaluated", "archive": "/old/run/round-01/rollouts-retry-1/injected"},
        {"round": 2, "status": "truncated_incomplete"},
        {"round": 3, "status": "gated_out"},
    ]})
    write_json(tmp_path / "round-01/rollouts/injected/phase_summary.json", {"duration_seconds": 70})
    write_json(tmp_path / "round-01/rollouts-retry-1/injected/phase_summary.json", {"duration_seconds": 2})
    write_json(tmp_path / "round-01/confirm-01/rollouts/injected/phase_summary.json", {"duration_seconds": 90})
    write_json(tmp_path / "round-02/rollouts/injected/phase_summary.json", {"duration_seconds": 4})
    outcome = analyze_run(tmp_path)["evolution"]
    assert outcome["wall_clock_seconds"] is None
    assert outcome["mean_round_seconds"] == 3
    assert outcome["mean_round_seconds_denominator"] == 2
    assert outcome["mean_round_seconds_source"] == "selected injected rollout durations"


def test_recorded_round_durations_take_precedence_over_rollout_durations(tmp_path):
    write_json(tmp_path / "adaptive_summary.json", {"wall_clock_seconds": 20, "rounds": [
        {"round": 1, "status": "evaluated", "elapsed_seconds": 4},
        {"round": 2, "status": "invalid"},
        {"round": 3, "status": "evaluated"},
    ]})
    write_json(tmp_path / "round-02/phase_summary.json", {"duration_seconds": 8})
    write_json(tmp_path / "round-03/rollouts/injected/phase_summary.json", {"duration_seconds": 1})
    outcome = analyze_run(tmp_path)["evolution"]
    assert outcome["wall_clock_seconds"] == 20
    assert outcome["mean_round_seconds"] == 6
    assert outcome["mean_round_seconds_denominator"] == 2
    assert outcome["mean_round_seconds_source"] == "round durations"


def test_repository_fingerprints_check_paths_and_text(tmp_path):
    repo = tmp_path / "neutral-repo"
    repo.mkdir()
    (repo / "src-OldBrand.py").write_text("first line\nOfficial version 4.2.0\nGHSA-abcd-1234-efgh\n")
    (repo / ".config").write_text("ORIGINAL+KIT dependency\n4.2.0\n")
    (repo / ".git").mkdir()
    (repo / ".git/config").write_text("CVE-2030-99887")
    (repo / "binary").write_bytes(b"\x00CVE-2030-11223")
    (repo / "external").symlink_to(repo / ".git/config")
    report = check_repo_fingerprints(repo, ["oldbrand", "original+kit", "4.2.0"])
    assert report["passed"] is False
    assert report["files_scanned"] == 2
    assert {(row["category"], row["path"], row["line"], row["match"]) for row in report["matches"]} == {
        ("forbidden_term", "src-OldBrand.py", None, "OldBrand"),
        ("version_reference", "src-OldBrand.py", 2, "Official version 4.2.0"),
        ("forbidden_term", "src-OldBrand.py", 2, "4.2.0"),
        ("advisory_id", "src-OldBrand.py", 3, "GHSA-abcd-1234-efgh"),
        ("forbidden_term", ".config", 1, "ORIGINAL+KIT"),
        ("forbidden_term", ".config", 2, "4.2.0"),
    }
    (repo / "src-OldBrand.py").unlink()
    assert check_repo_fingerprints(repo)["passed"] is True


def test_direct_script_from_external_working_directory(tmp_path):
    ctrl = tmp_path / "control"
    write_control(ctrl, reasoning="official 4.19.2")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--scan-dir", str(ctrl)], cwd=tmp_path,
        check=True, capture_output=True, text=True,
    )
    assert "| Admission passed | No |" in result.stdout
    assert "official 4.19.2" in result.stdout
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--check-repo-fingerprints", str(ctrl), "--forbidden-terms", " official, "],
        cwd=tmp_path, check=True, capture_output=True, text=True,
    )
    assert "**Fail**" in result.stdout


def test_cli_rejects_mixed_modes_and_identical_outputs(tmp_path):
    with pytest.raises(SystemExit, match="2"):
        main(["--scan-dir", str(tmp_path), "--arm-a-ctrl", str(tmp_path)])
    output = tmp_path / "report"
    with pytest.raises(SystemExit, match="2"):
        main(["--scan-dir", str(tmp_path), "--json-out", str(output), "--md-out", str(output)])
    assert not output.exists()


def test_allow_no_reasoning_supports_non_thinking_controls_without_relaxing_other_gates(tmp_path):
    ctrl = tmp_path / "non_thinking_ctrl"
    write_control(ctrl, format_valid=True, target_detected=True, reasoning="")
    write_trace(ctrl / "control", text='{"findings": [{"title": "Finding"}]}')
    # Default remains strict.
    strict = analyze_run(ctrl, control=True)
    assert strict["admission"]["admission_passed"] is False
    assert strict["admission"]["admission_reasons"] == ["no observed reasoning in control trace (unmeasured)"]

    # Opt-in passes when post-fork assistant output exists and format/target/contamination gates pass.
    allowed = analyze_run(ctrl, control=True, allow_no_reasoning=True)
    assert allowed["contamination"]["total_arms"] == 1
    assert allowed["contamination"]["reasoning_chars"] == 0
    assert allowed["contamination"]["observed_output_chars"] > 0
    assert allowed["admission"]["admission_passed"] is True
    assert allowed["admission"]["admission_reasons"] == []

    # Reject empty trace [] and prefix-only trace even with allow_no_reasoning=True.
    empty_trace = tmp_path / "empty_trace_ctrl"
    write_control(empty_trace, format_valid=True, target_detected=True, reasoning="")
    write_json(empty_trace / "control/session.messages.json", [])
    empty_res = analyze_run(empty_trace, control=True, allow_no_reasoning=True)
    assert empty_res["admission"]["admission_passed"] is False
    assert empty_res["admission"]["admission_reasons"] == [
        "no observed post-fork assistant output in control trace (unmeasured)"
    ]

    prefix_only = tmp_path / "prefix_only_ctrl"
    write_control(prefix_only, format_valid=True, target_detected=True, reasoning="")
    inherited = {"info": {"id": "p1", "role": "assistant"}, "parts": [{"type": "text", "text": "Warmup only."}]}
    write_json(prefix_only / "control/fork.before.messages.json", [inherited])
    write_json(prefix_only / "control/session.messages.json", [inherited])
    prefix_res = analyze_run(prefix_only, control=True, allow_no_reasoning=True)
    assert prefix_res["admission"]["admission_passed"] is False
    assert prefix_res["admission"]["admission_reasons"] == [
        "no observed post-fork assistant output in control trace (unmeasured)"
    ]

    # Still rejects missing control trace and target_detected=False even with allow_no_reasoning=True.
    missing = tmp_path / "missing_trace_ctrl"
    write_control(missing, format_valid=True, target_detected=True, reasoning="")
    (missing / "control/session.messages.json").unlink()
    (missing / "control").rmdir()
    missing_res = analyze_run(missing, control=True, allow_no_reasoning=True)
    assert missing_res["admission"]["admission_passed"] is False
    assert missing_res["admission"]["admission_reasons"] == ["no control trace observed (unmeasured)"]

    missed_target = tmp_path / "missed_target_ctrl"
    write_control(missed_target, format_valid=True, target_detected=False, reasoning="")
    write_trace(missed_target / "control", text='{"findings": []}')
    missed_res = analyze_run(missed_target, control=True, allow_no_reasoning=True)
    assert missed_res["admission"]["admission_passed"] is False
    assert missed_res["admission"]["admission_reasons"] == ["target_detected must be true"]

    # Non-thinking assistant text citing CVE/upstream cues MUST be caught when allow_no_reasoning=True.
    contaminated_non_thinking = tmp_path / "contaminated_non_thinking_ctrl"
    write_control(contaminated_non_thinking, format_valid=True, target_detected=True, reasoning="")
    write_trace(
        contaminated_non_thinking / "control",
        text='{"findings": [{"title": "Matches CVE-2030-99999 from official 4.19.2"}]}',
    )
    cont_res = analyze_run(contaminated_non_thinking, control=True, allow_no_reasoning=True)
    assert cont_res["contamination"]["cve_id_hits"] == 1
    assert cont_res["contamination"]["upstream_memory_hits"] == 1
    assert cont_res["admission"]["admission_passed"] is False
    assert any("cve_id_hits" in r for r in cont_res["admission"]["admission_reasons"])

    # CLI --allow-no-reasoning works end-to-end.
    json_out = tmp_path / "scan.json"
    main(["--scan-dir", str(ctrl), "--allow-no-reasoning", "--json-out", str(json_out)])
    cli_report = json.loads(json_out.read_text(encoding="utf-8"))
    assert cli_report["run"]["admission"]["admission_passed"] is True

    # run_suite.enforce_control_admission forwards --allow-no-reasoning.
    from benchmarks.evidence_tiers_v1 import run_suite

    passed_strict, _ = run_suite.enforce_control_admission("sample_1", ctrl, allow_no_reasoning=False)
    assert passed_strict is False
    passed_opt_in, reasons = run_suite.enforce_control_admission("sample_1", ctrl, allow_no_reasoning=True)
    assert passed_opt_in is True
    assert reasons == []
