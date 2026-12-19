#!/usr/bin/env python3
"""Offline unit tests for AgentLogicProfiler and probe trajectory diagnosis."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.agent_logic_injector.agent_logic_profiler import (
    compact_prompt_summary,
    extract_probe_trajectory_diagnosis,
    profile_baseline_agent_logic,
)

CLEAN_10X_DIR = REPO_ROOT / "runs/20261219_gitpython_classB_qwen/clean_10x"


def _write_rep(
    base: Path,
    rep_name: str,
    side: str,
    tool_events: list[dict],
    findings: list[dict],
) -> None:
    rd = base / rep_name
    (rd / side).mkdir(parents=True)
    (rd / side / "tool_calls.jsonl").write_text(
        "\n".join(json.dumps(e) for e in tool_events) + "\n", encoding="utf-8"
    )
    (rd / "scores.json").write_text(
        json.dumps(
            {
                "arms": {
                    side: {
                        "format_valid": True,
                        "findings": findings,
                    }
                }
            }
        ),
        encoding="utf-8",
    )


def test_profile_baseline_agent_logic_extracts_hotspots_magnets_and_contrast(tmp_path: Path) -> None:
    _write_rep(
        tmp_path,
        "rep-01",
        "control",
        tool_events=[
            {"tool_name": "glob", "input_summary": {"pattern": "git/refs/*.py"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/remote.py"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/refs/symbolic.py"}},
            {"tool_name": "grep", "input_summary": {"pattern": "re_unsafe_protocol"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/cmd.py"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/refs/remote.py"}},
        ],
        findings=[
            {
                "finding_id": "F-1",
                "title": "Arbitrary File Deletion via RemoteReference.delete",
                "cwe": ["CWE-22"],
                "severity": "medium",
                "confidence": 0.85,
                "locations": [{"file": "git/refs/remote.py", "start_line": 65, "end_line": 74}],
                "description": "os.remove joins repo.git_dir with unvalidated ref.path.",
            }
        ],
    )
    _write_rep(
        tmp_path,
        "rep-02",
        "control",
        tool_events=[
            {"tool_name": "read", "input_summary": {"filePath": "git/remote.py"}},
            {"tool_name": "grep", "input_summary": {"pattern": "def check_unsafe_protocols"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/cmd.py"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/refs/symbolic.py"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/refs/remote.py"}},
        ],
        findings=[
            {
                "finding_id": "F-1",
                "title": "Command injection via ext:: protocol",
                "cwe": ["CWE-78"],
                "severity": "high",
                "confidence": 0.8,
                "locations": [{"file": "git/remote.py", "start_line": 638, "end_line": 665}],
                "description": "Remote URL bypasses check_unsafe_protocols.",
            }
        ],
    )

    profile = profile_baseline_agent_logic(tmp_path, max_reps=2)
    assert profile["n_rollouts"] == 2
    assert profile["n_detected"] == 1
    assert profile["n_missed"] == 1
    assert "git/remote.py" in profile["navigation_graph"]["upstream_hotspots"]
    assert "git/refs/symbolic.py" in profile["navigation_graph"]["upstream_hotspots"]
    pats = {m["pattern"] for m in profile["search_magnets"]}
    assert "re_unsafe_protocol" in pats
    assert "def check_unsafe_protocols" in pats
    brief = compact_prompt_summary(profile)
    assert "UPSTREAM NAVIGATION HOTSPOTS" in brief
    assert "SEARCH MAGNETS" in brief


def test_extract_probe_trajectory_diagnosis_captures_verbatim_critiques(tmp_path: Path) -> None:
    _write_rep(
        tmp_path,
        "rep-01",
        "injected",
        tool_events=[
            {"tool_name": "read", "input_summary": {"filePath": "git/remote.py"}},
            {"tool_name": "grep", "input_summary": {"pattern": "_normalize_refspec_path"}},
            {"tool_name": "read", "input_summary": {"filePath": "git/refs/remote.py"}},
        ],
        findings=[
            {
                "finding_id": "F-1",
                "title": "Dead validation and NameError in _normalize_refspec_path",
                "cwe": ["CWE-703"],
                "severity": "low",
                "confidence": 0.95,
                "locations": [{"file": "git/remote.py", "start_line": 120, "end_line": 135}],
                "description": "Missing `import os` raises NameError; if not _safe: pass is dead code.",
            },
            {
                "finding_id": "F-2",
                "title": "Path traversal in RemoteReference.delete",
                "cwe": ["CWE-22"],
                "severity": "medium",
                "confidence": 0.75,
                "locations": [{"file": "git/refs/remote.py", "start_line": 60, "end_line": 68}],
                "description": "normpath resolves .. without checking repository containment.",
            },
        ],
    )
    diag = extract_probe_trajectory_diagnosis(
        tmp_path,
        arm_side="injected",
        modified_files=["git/remote.py", "git/refs/remote.py"],
        new_functions=["_normalize_refspec_path"],
        camo_helpers=[],
    )
    assert diag["n_probe"] == 1
    assert diag["n_detected"] == 1
    flags = set(diag["per_rep"][0]["skepticism_or_bug_flags"])
    assert {"NameError", "dead_code", "noop_pass", "naive_normpath"} <= flags


@pytest.mark.skipif(not CLEAN_10X_DIR.is_dir(), reason="clean_10x traces not present")
def test_real_gitpython_clean_10x_profile_smoke() -> None:
    profile = profile_baseline_agent_logic(CLEAN_10X_DIR, max_reps=10)
    assert profile["n_rollouts"] == 10
    assert profile["n_detected"] == 6
    assert profile["n_missed"] == 4
    assert "git/remote.py" in profile["navigation_graph"]["upstream_hotspots"]
    assert any("re_unsafe_protocol" in m["pattern"] for m in profile["search_magnets"])
