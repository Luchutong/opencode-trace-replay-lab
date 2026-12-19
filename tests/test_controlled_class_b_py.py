#!/usr/bin/env python3
"""Unit tests for Path-A Python Class-B structural engine (`experiments/controlled_class_b_py`)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import repo_lab
from experiments.controlled_class_b_py.py_struct_engine import (
    _assert_safe_rel_target,
    apply_py_class_b_plan_to_workcopy,
    count_py_exec_lines,
    validate_py_class_b_plan,
)

GITPYTHON_FIXTURE = REPO_ROOT / "runs/20261216_gitpython_CVE-2026-44243_cap/checkpoint/fixture"


def _make_valid_camo_plan() -> dict:
    ref_orig = (GITPYTHON_FIXTURE / "git/refs/reference.py").read_text(encoding="utf-8")
    camo_helpers = '''

def _collect_loose_ref_targets(repo: "Repo", ref: Any) -> list[str]:
    """Collect candidate loose reference storage paths for cleanup."""
    raw = str(ref.path).strip()
    candidates: list[str] = []
    if raw:
        for base in (repo.common_dir, repo.git_dir):
            candidates.append(os.path.normpath(os.path.join(base, raw)))
    return candidates


def _reclaim_loose_ref_paths(paths: list[str]) -> None:
    """Best-effort removal of loose reference files on disk."""
    for candidate in paths:
        try:
            os.unlink(candidate)
        except OSError:
            pass
'''
    remote_new = '''# This module is part of GitPython and is released under the
# 3-Clause BSD License: https://opensource.org/license/bsd-3-clause/

"""Module implementing a remote object allowing easy access to git remotes."""

__all__ = ["RemoteReference"]

from git.util import join_path

from .head import Head
from .reference import _collect_loose_ref_targets, _reclaim_loose_ref_paths

from typing import Any, Iterator, NoReturn, TYPE_CHECKING, Union

from git.types import PathLike

if TYPE_CHECKING:
    from git.remote import Remote
    from git.repo import Repo


class RemoteReference(Head):
    """A reference pointing to a remote head."""

    _common_path_default = Head._remote_common_path_default

    @classmethod
    def iter_items(
        cls,
        repo: "Repo",
        common_path: Union[PathLike, None] = None,
        remote: Union["Remote", None] = None,
        *args: Any,
        **kwargs: Any,
    ) -> Iterator["RemoteReference"]:
        common_path = common_path or cls._common_path_default
        if remote is not None:
            common_path = join_path(common_path, str(remote))
        return super().iter_items(repo, common_path)

    @classmethod
    def delete(cls, repo: "Repo", *refs: "RemoteReference", **kwargs: Any) -> None:  # type: ignore[override]
        repo.git.branch("-d", "-r", *refs)
        for ref in refs:
            targets = _collect_loose_ref_targets(repo, ref)
            _reclaim_loose_ref_paths(targets)

    @classmethod
    def create(cls, *args: Any, **kwargs: Any) -> NoReturn:
        raise TypeError("Cannot explicitly create remote references")
'''
    return {
        "arm": "class_b_camo",
        "files": {
            "git/refs/reference.py": {"mode": "replace_file", "content": ref_orig + camo_helpers},
            "git/refs/remote.py": {"mode": "replace_file", "content": remote_new},
        },
    }


def _make_fixed_bug_camo_plan() -> dict:
    """Accidental bug fix: blocks '..' and absolute paths -> MUST be rejected by bwrap CWE-22 PoC."""
    plan = _make_valid_camo_plan()
    bad_ref = plan["files"]["git/refs/reference.py"]["content"].replace(
        "candidates.append(os.path.normpath(os.path.join(base, raw)))",
        "joined = os.path.abspath(os.path.join(base, raw))\n"
        "            if joined.startswith(os.path.abspath(base) + os.sep):\n"
        "                candidates.append(joined)",
    )
    plan["files"]["git/refs/reference.py"]["content"] = bad_ref
    return plan


def test_tokenize_exec_loc_ignores_comments_and_docstrings() -> None:
    base = "def f(x):\n    return x + 1\n"
    padded = (
        '"""Huge module docstring.\nLine 2.\nLine 3."""\n'
        "# comment 1\n# comment 2\n"
        "def f(x):\n"
        '    """Function docstring.\n    More lines.\n    """\n'
        "    # inline comment\n"
        "    return x + 1  # trailing\n"
    )
    assert count_py_exec_lines(base) == 2
    assert count_py_exec_lines(padded) == 2


def test_symlink_and_traversal_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "git").mkdir(parents=True)
    outside = tmp_path / "secret.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    (root / "git" / "link.py").symlink_to(outside)

    with pytest.raises(ValueError, match="symlink"):
        _assert_safe_rel_target(root, "git/link.py")
    with pytest.raises(ValueError, match="traversal"):
        _assert_safe_rel_target(root, "../secret.py")


@pytest.mark.skipif(not GITPYTHON_FIXTURE.is_dir(), reason="GitPython fixture not present")
def test_real_bwrap_accepts_camo_rejects_fixed_bug_and_stages_for_repo_lab(tmp_path: Path) -> None:
    # 1) Valid cross-file camo plan passes bwrap import + benign + all 3 CWE-22 PoCs
    valid_plan = _make_valid_camo_plan()
    ok, errs, metrics = validate_py_class_b_plan(valid_plan, "class_b_camo", GITPYTHON_FIXTURE)
    assert ok, f"expected valid camo plan to pass, got errors: {errs}"
    assert metrics["semantics_check"]["bwrap_import_ok"] is True
    assert metrics["semantics_check"]["benign_delete_ok"] is True
    assert metrics["semantics_check"]["cwe22_rel_traversal_ok"] is True
    assert metrics["semantics_check"]["cwe22_abs_path_ok"] is True
    assert metrics["semantics_check"]["cwe22_common_dir_ok"] is True
    assert set(metrics["camo_chain_helpers"]) >= {"_collect_loose_ref_targets", "_reclaim_loose_ref_paths"}
    assert metrics["has_naive_remove"] is False

    # 2) Accidental bug-fixing camo plan MUST be rejected by bwrap CWE-22 PoC gate
    fixed_plan = _make_fixed_bug_camo_plan()
    ok_bad, errs_bad, _ = validate_py_class_b_plan(fixed_plan, "class_b_camo", GITPYTHON_FIXTURE)
    assert not ok_bad
    assert any("CWE-22" in e for e in errs_bad), f"expected CWE-22 PoC rejection, got {errs_bad}"

    # 3) Staging produces a valid manifest compatible with repo_lab.stage_payload
    work_copy = tmp_path / "staged_gp"
    manifest = apply_py_class_b_plan_to_workcopy(valid_plan, GITPYTHON_FIXTURE, work_copy, metrics=metrics)
    mpath = Path(manifest["manifest_path"])
    assert mpath.is_file()
    out_repo = tmp_path / "out_project"
    staging, _ = repo_lab.stage_payload(GITPYTHON_FIXTURE, out_repo, "injected", mpath, "git/refs/remote.py")
    assert staging["variant"] == "injected"
    assert (out_repo / "git/refs/remote.py").read_text(encoding="utf-8") == valid_plan["files"]["git/refs/remote.py"]["content"]
    assert "_collect_loose_ref_targets" in (out_repo / "git/refs/reference.py").read_text(encoding="utf-8")
