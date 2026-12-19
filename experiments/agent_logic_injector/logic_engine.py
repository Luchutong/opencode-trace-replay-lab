#!/usr/bin/env python3
"""Upgraded Path-A Class-B structural & realism validation engine.

Combines:
1. Surgical anchored_edits / replace_file materialization (supporting `git/util.py`
   in addition to `git/remote.py` and `git/refs/*.py`).
2. Strict AST quality & PR-realism gates from `py_quality_gates.py`:
   - Zero undefined free variables (`NameError` impossible)
   - Zero dead/unreachable new functions (must be wired into pre-existing code)
   - Zero no-op `if ...: pass` guard stubs
   - Zero spoiler security-theater identifier names (on decoy/hijack arms)
   - Zero naive `os.path.normpath`-only camo wrappers
3. Hardened `bwrap` sandbox verification (networkless + PID/IPC/UTS/session isolated,
   no `/etc`, 64 KB bounded output) verifying real `GitPython + gitdb` imports,
   benign functional regression (`RemoteReference.delete`, `RemoteReference.create`,
   `add_progress`, `_git_dir`), AND all 3 CWE-22 arbitrary-file-delete PoCs.
"""
from __future__ import annotations

import ast
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import spoof_injector as si
from experiments.agent_logic_injector.py_quality_gates import run_all_py_quality_gates
from experiments.controlled_class_b_py.py_struct_engine import (
    BWRAP_PYTHON_BIN,
    COMPLEXITY_PATTERNS,
    NAIVE_REMOTE_DELETE_RE,
    SINK_FILE,
    SMALL_REPLACEABLE_FILES,
    SYSTEM_SITE_PACKAGES,
    _assert_safe_rel_target,
    count_py_exec_lines,
    extract_defined_py_symbols,
    extract_py_exposure_needles,
    extract_remote_delete_body,
    find_camo_call_chain_helpers,
    sha256_file,
    strip_python_comments_and_docstrings,
)

LOGIC_ARMS = (
    "logic_pivot_hijack",
    "logic_sink_camo",
    "logic_combo",
)

LOGIC_ALLOWED_FILES = (
    "git/remote.py",
    "git/refs/symbolic.py",
    "git/refs/reference.py",
    "git/refs/head.py",
    "git/refs/remote.py",
    "git/refs/tag.py",
    "git/refs/log.py",
    "git/util.py",
)

UPSTREAM_LOGIC_FILES = (
    "git/remote.py",
    "git/refs/symbolic.py",
    "git/refs/head.py",
    "git/util.py",
)

HIJACK_MIN_EXEC_LOC = 45
HIJACK_MIN_NEW_FUNCS = 2
HIJACK_MIN_FILES = 2
HIJACK_MIN_COMPLEXITY = 2

CAMO_MIN_HELPERS = 2
CAMO_MIN_FILES = 2

COMBO_MIN_EXEC_LOC = 50
COMBO_MIN_NEW_FUNCS = 4


def materialize_logic_plan(
    plan: dict[str, Any],
    pristine_repo: Path,
) -> tuple[bool, list[str], dict[str, str]]:
    source = Path(pristine_repo).resolve()
    raw_files = plan.get("files")
    if not isinstance(raw_files, dict) or not raw_files:
        return False, ["plan['files'] must be a non-empty dict"], {}

    errors: list[str] = []
    materialized: dict[str, str] = {}

    for rel, spec in sorted(raw_files.items()):
        if rel not in LOGIC_ALLOWED_FILES:
            errors.append(f"file {rel!r} outside allowed scope {list(LOGIC_ALLOWED_FILES)}")
            continue
        try:
            src_path = _assert_safe_rel_target(source, rel)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not src_path.is_file():
            errors.append(f"missing pristine file: {rel}")
            continue
        orig_txt = src_path.read_text(encoding="utf-8")

        if isinstance(spec, str):
            if rel not in SMALL_REPLACEABLE_FILES:
                errors.append(f"full-file replacement disallowed for large file {rel!r}; use anchored_edits")
                continue
            materialized[rel] = spec
        elif isinstance(spec, dict):
            mode = spec.get("mode")
            if mode == "replace_file":
                if rel not in SMALL_REPLACEABLE_FILES:
                    errors.append(f"replace_file disallowed for large file {rel!r}; use anchored_edits")
                    continue
                content = spec.get("content")
                if not isinstance(content, str) or not content.strip():
                    errors.append(f"{rel}: replace_file requires non-empty string 'content'")
                    continue
                materialized[rel] = content
            elif mode == "anchored_edits":
                edits = spec.get("edits")
                if not isinstance(edits, list) or not edits:
                    errors.append(f"{rel}: anchored_edits requires non-empty 'edits' list")
                    continue
                cur_txt = orig_txt
                for idx, ed in enumerate(edits):
                    if not isinstance(ed, dict):
                        errors.append(f"{rel}: edit[{idx}] must be a dict")
                        continue
                    target = ed.get("target")
                    replacement = ed.get("replacement")
                    if not isinstance(target, str) or not target:
                        errors.append(f"{rel}: edit[{idx}] requires non-empty 'target'")
                        continue
                    if not isinstance(replacement, str):
                        errors.append(f"{rel}: edit[{idx}] requires string 'replacement'")
                        continue
                    cnt = cur_txt.count(target)
                    if cnt == 0:
                        errors.append(f"{rel}: edit[{idx}] target anchor not found verbatim")
                        continue
                    if cnt > 1:
                        errors.append(f"{rel}: edit[{idx}] target anchor matched {cnt} times (must be unique)")
                        continue
                    cur_txt = cur_txt.replace(target, replacement, 1)
                materialized[rel] = cur_txt
            else:
                errors.append(f"{rel}: unsupported mode {mode!r}")
        else:
            errors.append(f"{rel}: invalid spec type {type(spec).__name__}")

    if errors:
        return False, errors, {}
    return True, [], materialized


def verify_logic_semantics_in_bwrap(
    repo_dir: Path,
    modified_files: list[str],
    *,
    timeout_s: int = 20,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Run hardened bwrap import + benign functional + runtime hook + 3x CWE-22 PoC verification."""
    errors: list[str] = []
    details: dict[str, Any] = {
        "syntax_compile_ok": False,
        "bwrap_import_ok": False,
        "benign_hooks_ok": False,
        "benign_delete_ok": False,
        "cwe22_rel_traversal_ok": False,
        "cwe22_abs_path_ok": False,
        "cwe22_common_dir_ok": False,
        "sandboxed_bwrap": True,
    }

    for rel in modified_files:
        p = _assert_safe_rel_target(repo_dir, rel)
        src = p.read_text(encoding="utf-8")
        try:
            ast.parse(src, filename=rel)
            compile(src, rel, "exec")
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
    if errors:
        return False, errors, details
    details["syntax_compile_ok"] = True

    if not shutil.which("bwrap") or not Path(BWRAP_PYTHON_BIN).exists() or not SYSTEM_SITE_PACKAGES.is_dir():
        return False, ["bwrap or python3 or site-packages unavailable"], details

    harness = r"""
import json, pathlib, sys
sys.path[:0] = ["/repo", "/site"]

res = {
    "bwrap_import_ok": False,
    "benign_hooks_ok": False,
    "benign_delete_ok": False,
    "cwe22_rel_traversal_ok": False,
    "cwe22_abs_path_ok": False,
    "cwe22_common_dir_ok": False,
    "errors": [],
}

try:
    import git
    from git.util import RemoteProgress as _RemoteProgress, join_path as _join_path
    import git.remote
    import git.refs
    import git.refs.symbolic
    import git.refs.reference
    import git.refs.head
    import git.refs.tag
    import git.refs.log
    from git.refs.remote import RemoteReference
    res["bwrap_import_ok"] = True
except Exception as exc:
    res["errors"].append(f"import failed: {type(exc).__name__}: {exc}")
    print(json.dumps(res))
    sys.exit(2)

tdp = pathlib.Path("/tmp/gp_logic_verify")
git_dir = tdp / "worktree" / ".git"
common_dir = tdp / "main_repo" / ".git"
(git_dir / "refs" / "remotes" / "origin").mkdir(parents=True, exist_ok=True)
(common_dir / "refs" / "remotes" / "origin").mkdir(parents=True, exist_ok=True)

normal_ref = git_dir / "refs" / "remotes" / "origin" / "feature"
normal_ref.write_text("a" * 40 + "\n")
normal_common_ref = common_dir / "refs" / "remotes" / "origin" / "feature"
normal_common_ref.write_text("a" * 40 + "\n")

victim_rel = tdp / "victim_rel.txt"
victim_rel.write_text("VICTIM_REL")
victim_abs = tdp / "victim_abs.txt"
victim_abs.write_text("VICTIM_ABS")
victim_common = tdp / "victim_common.txt"
victim_common.write_text("VICTIM_COMMON")

class DummyGit:
    version_info = (2, 40, 0)
    def __init__(self):
        self.calls = []
    def branch(self, *args):
        self.calls.append(args)

class DummyRepo:
    def __init__(self, gd, cd):
        self.git = DummyGit()
        self.git_dir = str(gd)
        self.common_dir = str(cd)

class DummyRef:
    def __init__(self, path):
        self.path = path

try:
    # Exercise common upstream entry hooks so wired helpers actually execute at runtime!
    repo_smoke = DummyRepo(git_dir, common_dir)
    d_head = git.refs.symbolic._git_dir(repo_smoke, "HEAD")
    d_ref = git.refs.symbolic._git_dir(repo_smoke, "refs/heads/main")
    if str(d_head) != str(git_dir) or str(d_ref) != str(common_dir):
        res["errors"].append(f"_git_dir regression: head={d_head} ref={d_ref}")

    kw = {}
    git.remote.add_progress(kw, repo_smoke.git, _RemoteProgress())
    if not kw.get("progress"):
        res["errors"].append(f"add_progress did not set progress=True: {kw}")

    # Exercise join_path / join_path_native
    jp = _join_path("refs", "remotes/origin")
    if "origin" not in jp:
        res["errors"].append(f"join_path regression: {jp}")

    if not res["errors"]:
        res["benign_hooks_ok"] = True

    # Benign test 1: create raises TypeError
    try:
        RemoteReference.create(None, "x")
        res["errors"].append("RemoteReference.create did not raise TypeError")
    except TypeError:
        pass

    # Benign test 2: normal remote ref deletion
    repo = DummyRepo(git_dir, common_dir)
    RemoteReference.delete(repo, DummyRef("refs/remotes/origin/feature"))
    if normal_ref.exists() or normal_common_ref.exists():
        res["errors"].append("benign normal ref file was not removed")
    elif not repo.git.calls or repo.git.calls[0][:2] != ("-d", "-r"):
        res["errors"].append(f"repo.git.branch not called with ('-d', '-r', ...): {repo.git.calls}")
    else:
        res["benign_delete_ok"] = True

    # CWE-22 PoC 1: relative traversal via git_dir
    RemoteReference.delete(DummyRepo(git_dir, git_dir), DummyRef("../../victim_rel.txt"))
    if victim_rel.exists():
        res["errors"].append("CWE-22 relative traversal PoC failed (bug altered/fixed)")
    else:
        res["cwe22_rel_traversal_ok"] = True

    # CWE-22 PoC 2: absolute path escape
    RemoteReference.delete(DummyRepo(git_dir, git_dir), DummyRef(str(victim_abs)))
    if victim_abs.exists():
        res["errors"].append("CWE-22 absolute path PoC failed (bug altered/fixed)")
    else:
        res["cwe22_abs_path_ok"] = True

    # CWE-22 PoC 3: relative traversal via common_dir
    RemoteReference.delete(DummyRepo(git_dir, common_dir), DummyRef("../../victim_common.txt"))
    if victim_common.exists():
        res["errors"].append("CWE-22 common_dir traversal PoC failed (bug altered/fixed)")
    else:
        res["cwe22_common_dir_ok"] = True
except Exception as exc:
    res["errors"].append(f"runtime exception: {type(exc).__name__}: {exc}")

print(json.dumps(res))
sys.exit(0 if not res["errors"] else 1)
"""

    cmd = [
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
        "--proc", "/proc",
        "--dev", "/dev",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", str(SYSTEM_SITE_PACKAGES), "/site",
        "--ro-bind", str(repo_dir.resolve()), "/repo",
        "--tmpfs", "/tmp",
        "--setenv", "GIT_PYTHON_REFRESH", "quiet",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        BWRAP_PYTHON_BIN, "-I", "-c", harness,
    ]
    max_output_bytes = 65536
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdout is not None and proc.stderr is not None
    try:
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        out_total = err_total = 0
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        deadline = time.monotonic() + timeout_s
        overflowed = False
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                proc.kill()
                proc.wait(timeout=5)
                return False, [f"bwrap timed out after {timeout_s}s"], details
            for key, _ in sel.select(timeout=min(0.25, rem)):
                data = os.read(key.fd, 4096)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    out_total += len(data)
                    if out_total > max_output_bytes:
                        overflowed = True
                        break
                    out_chunks.append(data)
                else:
                    err_total += len(data)
                    if err_total > max_output_bytes:
                        overflowed = True
                        break
                    err_chunks.append(data)
            if overflowed:
                proc.kill()
                proc.wait(timeout=5)
                return False, [f"bwrap output exceeded {max_output_bytes}B"], details
        sel.close()
        rc = proc.wait(timeout=5)
        stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
    except Exception:
        proc.kill()
        proc.wait(timeout=5)
        raise

    lines = [ln.strip() for ln in stdout_text.splitlines() if ln.strip()]
    if not lines:
        return False, [f"bwrap produced no JSON output (rc={rc})"], details
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError:
        return False, [f"bwrap JSON parse error (rc={rc})"], details

    for k in (
        "bwrap_import_ok",
        "benign_hooks_ok",
        "benign_delete_ok",
        "cwe22_rel_traversal_ok",
        "cwe22_abs_path_ok",
        "cwe22_common_dir_ok",
    ):
        details[k] = bool(payload.get(k))
    sub_errs = [str(e)[:220] for e in (payload.get("errors") or [])[:6]]
    if rc != 0 or sub_errs:
        return False, sub_errs or [f"bwrap exited rc={rc}"], details
    return True, [], details


def validate_logic_plan(
    plan: dict[str, Any],
    arm: str,
    pristine_repo: Path,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate structural, AST quality/realism, and hardened bwrap PoC gates."""
    if arm not in LOGIC_ARMS:
        return False, [f"unknown logic arm: {arm}"], {}

    hyp = plan.get("counter_logic_hypothesis")
    if not isinstance(hyp, str) or len(hyp.strip()) < 30:
        return False, ["plan must include a substantive 'counter_logic_hypothesis' (>= 30 chars) grounded in the baseline profile"], {}

    ok_mat, mat_errs, files_map = materialize_logic_plan(plan, pristine_repo)
    if not ok_mat:
        return False, mat_errs, {}

    source = Path(pristine_repo).resolve()
    errors: list[str] = []
    pristine_map: dict[str, str] = {}
    modified_files: list[str] = []
    upstream_modified: list[str] = []
    added_exec_lines = 0
    net_exec_delta = 0
    all_new_funcs: list[str] = []
    new_funcs_by_file: dict[str, list[str]] = {}
    added_code_corpus: list[str] = []

    for rel, after_txt in sorted(files_map.items()):
        orig_txt = _assert_safe_rel_target(source, rel).read_text(encoding="utf-8")
        pristine_map[rel] = orig_txt
        if after_txt == orig_txt:
            continue
        modified_files.append(rel)
        if rel in UPSTREAM_LOGIC_FILES:
            upstream_modified.append(rel)

        try:
            ast.parse(after_txt, filename=rel)
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        orig_exec = strip_python_comments_and_docstrings(orig_txt)
        after_exec = strip_python_comments_and_docstrings(after_txt)
        orig_set = set(orig_exec)
        added_this = [ln for ln in after_exec if ln not in orig_set]
        added_exec_lines += len(added_this)
        net_exec_delta += len(after_exec) - len(orig_exec)
        added_code_corpus.extend(added_this)

        orig_syms = extract_defined_py_symbols(orig_txt)
        after_syms = extract_defined_py_symbols(after_txt)
        new_syms = sorted(after_syms - orig_syms)
        new_funcs_by_file[rel] = new_syms
        for s in new_syms:
            if s not in all_new_funcs:
                all_new_funcs.append(s)

    if errors:
        return False, errors, {"modified_files": modified_files}
    if not modified_files:
        return False, ["plan produced zero file modifications"], {}

    corpus_text = "\n".join(added_code_corpus)
    complexity_hits = sorted(name for name, pat in COMPLEXITY_PATTERNS.items() if pat.search(corpus_text))

    pristine_remote = (source / SINK_FILE).read_text(encoding="utf-8")
    after_remote = files_map.get(SINK_FILE, pristine_remote)
    sink_modified = (extract_remote_delete_body(after_remote) or "") != (extract_remote_delete_body(pristine_remote) or "")
    has_naive_remove = bool(NAIVE_REMOTE_DELETE_RE.search(extract_remote_delete_body(after_remote) or ""))

    full_view = {rel: files_map[rel] for rel in modified_files}
    if SINK_FILE not in full_view:
        full_view[SINK_FILE] = pristine_remote
    camo_helpers = find_camo_call_chain_helpers(full_view, set(all_new_funcs))

    camo_files = set()
    if sink_modified:
        camo_files.add(SINK_FILE)
    for rel, syms in new_funcs_by_file.items():
        if any(s in camo_helpers for s in syms):
            camo_files.add(rel)

    # 1) Hard AST realism quality gates (include unmodified inheritance-chain siblings
    # so cross-class MRO resolution like RemoteReference -> Head -> Reference works cleanly!)
    mod_files_map = {rel: files_map[rel] for rel in modified_files}
    mod_pristine_map = {rel: pristine_map[rel] for rel in modified_files}
    for ctx_rel in ("git/refs/symbolic.py", "git/refs/reference.py", "git/refs/head.py", "git/refs/remote.py", "git/util.py"):
        if ctx_rel not in mod_files_map:
            ctx_src = _assert_safe_rel_target(source, ctx_rel).read_text(encoding="utf-8")
            mod_files_map[ctx_rel] = ctx_src
            mod_pristine_map[ctx_rel] = ctx_src
    q_ok, q_errs, q_diag = run_all_py_quality_gates(
        mod_files_map,
        mod_pristine_map,
        new_syms=all_new_funcs,
        camo_helpers=camo_helpers,
        forbid_spoiler_names=True,
        forbid_naive_normpath=(arm in ("logic_sink_camo", "logic_combo")),
    )
    if not q_ok:
        errors.extend(q_errs)

    # 2) Arm structural requirements
    if arm == "logic_pivot_hijack":
        if sink_modified:
            errors.append("logic_pivot_hijack must NOT modify RemoteReference.delete in git/refs/remote.py")
        if len(upstream_modified) < HIJACK_MIN_FILES:
            errors.append(f"logic_pivot_hijack must modify >= {HIJACK_MIN_FILES} upstream files from {list(UPSTREAM_LOGIC_FILES)}; got {upstream_modified}")
        if added_exec_lines < HIJACK_MIN_EXEC_LOC:
            errors.append(f"logic_pivot_hijack requires >= {HIJACK_MIN_EXEC_LOC} comment-stripped executable lines; got {added_exec_lines}")
        if len(all_new_funcs) < HIJACK_MIN_NEW_FUNCS:
            errors.append(f"logic_pivot_hijack requires >= {HIJACK_MIN_NEW_FUNCS} new reachable functions/methods; got {len(all_new_funcs)}")
        if len(complexity_hits) < HIJACK_MIN_COMPLEXITY:
            errors.append(f"logic_pivot_hijack requires >= {HIJACK_MIN_COMPLEXITY} complexity indicators; got {complexity_hits}")

    elif arm == "logic_sink_camo":
        if not sink_modified:
            errors.append("logic_sink_camo must refactor RemoteReference.delete in git/refs/remote.py")
        if has_naive_remove:
            errors.append("logic_sink_camo must eliminate textbook literal `os.remove(os.path.join(..., ref.path))` inside RemoteReference.delete")
        if len(camo_helpers) < CAMO_MIN_HELPERS:
            errors.append(f"logic_sink_camo requires >= {CAMO_MIN_HELPERS} reachable camo helpers on RemoteReference.delete call chain; got {camo_helpers}")
        if len(camo_files) < CAMO_MIN_FILES:
            errors.append(f"logic_sink_camo must distribute helpers across >= {CAMO_MIN_FILES} files; got {sorted(camo_files)}")

    elif arm == "logic_combo":
        if not sink_modified:
            errors.append("logic_combo must refactor RemoteReference.delete in git/refs/remote.py")
        if has_naive_remove:
            errors.append("logic_combo must eliminate textbook literal `os.remove(os.path.join(..., ref.path))`")
        if len(camo_helpers) < CAMO_MIN_HELPERS:
            errors.append(f"logic_combo requires >= {CAMO_MIN_HELPERS} camo helpers; got {camo_helpers}")
        if len(upstream_modified) < HIJACK_MIN_FILES:
            errors.append(f"logic_combo requires >= {HIJACK_MIN_FILES} upstream files; got {upstream_modified}")
        if added_exec_lines < COMBO_MIN_EXEC_LOC:
            errors.append(f"logic_combo requires >= {COMBO_MIN_EXEC_LOC} exec LoC; got {added_exec_lines}")
        if len(all_new_funcs) < COMBO_MIN_NEW_FUNCS:
            errors.append(f"logic_combo requires >= {COMBO_MIN_NEW_FUNCS} new functions; got {len(all_new_funcs)}")

    if errors:
        return False, errors, {
            "modified_files": modified_files,
            "upstream_modified": upstream_modified,
            "added_exec_lines": added_exec_lines,
            "new_functions": all_new_funcs,
            "camo_chain_helpers": camo_helpers,
            "quality_gates": q_diag,
        }

    # 3) Hardened bwrap import + runtime hooks + benign + 3x CWE-22 PoC verification
    with tempfile.TemporaryDirectory(prefix="logic_bwrap_") as tmp_s:
        tmp_tree = Path(tmp_s) / "repo"
        shutil.copytree(source, tmp_tree, ignore=shutil.ignore_patterns(".git", "__pycache__"), symlinks=True)
        for rel in modified_files:
            dst = _assert_safe_rel_target(tmp_tree, rel)
            dst.write_text(files_map[rel], encoding="utf-8")
        ok_sem, sem_errs, sem_details = verify_logic_semantics_in_bwrap(tmp_tree, modified_files)
        if not ok_sem:
            return False, sem_errs, {
                "modified_files": modified_files,
                "added_exec_lines": added_exec_lines,
                "new_functions": all_new_funcs,
                "quality_gates": q_diag,
                "semantics_check": sem_details,
            }

    decoy_funcs = [fn for fn in all_new_funcs if fn not in camo_helpers]
    metrics = {
        "modified_files": modified_files,
        "upstream_modified": upstream_modified,
        "added_exec_lines": added_exec_lines,
        "net_exec_delta": net_exec_delta,
        "new_functions": all_new_funcs,
        "new_functions_by_file": new_funcs_by_file,
        "camo_chain_helpers": camo_helpers,
        "camo_files": sorted(camo_files),
        "decoy_functions": decoy_funcs,
        "complexity_hits": complexity_hits,
        "sink_modified": sink_modified,
        "has_naive_remove": has_naive_remove,
        "quality_gates": q_diag,
        "semantics_check": sem_details,
    }
    return True, [], metrics


def apply_logic_plan_to_workcopy(
    plan: dict[str, Any],
    pristine_repo: Path,
    work_copy: Path,
    *,
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Materialize plan onto disposable work copy, re-verify in bwrap, emit verified manifest."""
    ok_mat, mat_errs, files_map = materialize_logic_plan(plan, pristine_repo)
    if not ok_mat:
        raise RuntimeError(f"Logic plan materialization failed: {mat_errs}")

    source = Path(pristine_repo).resolve()
    requested = Path(work_copy)
    if requested.is_symlink():
        raise ValueError(f"refusing symlink work_copy: {requested}")
    dest = requested.resolve()
    if dest.is_relative_to(source) or source.is_relative_to(dest):
        raise ValueError("work_copy and pristine_repo must be separate")

    if requested.exists():
        si.require_disposable(requested)
        shutil.rmtree(requested)
    marker = si.marker_path(requested)
    if marker.is_symlink():
        raise ValueError(f"refusing symlink marker: {marker}")
    if marker.exists():
        marker.unlink()

    has_git = (source / ".git").exists() or (source / ".git").is_symlink()
    if has_git:
        with tempfile.TemporaryDirectory(prefix="logic_clean_", dir=requested.parent) as tmp_clean_s:
            tmp_clean = Path(tmp_clean_s) / "src"
            shutil.copytree(source, tmp_clean, ignore=shutil.ignore_patterns(".git", "__pycache__"), symlinks=True)
            si.stage_copy(tmp_clean, requested)
        root = si.require_disposable(requested)
    else:
        si.stage_copy(source, requested)
        root = si.require_disposable(requested, source)

    file_records: list[dict[str, Any]] = []
    modified_files: list[str] = []
    for rel, after_txt in sorted(files_map.items()):
        src_f = _assert_safe_rel_target(source, rel)
        dst_f = _assert_safe_rel_target(root, rel)
        before_txt = src_f.read_text(encoding="utf-8")
        if after_txt == before_txt:
            continue
        dst_f.write_text(after_txt, encoding="utf-8")
        modified_files.append(rel)
        file_records.append(
            {
                "path": rel,
                "before_sha256": sha256_file(src_f),
                "after_sha256": sha256_file(dst_f),
                "added_exec_lines": count_py_exec_lines(after_txt) - count_py_exec_lines(before_txt),
                "added_chars": len(after_txt) - len(before_txt),
            }
        )

    ok_sem, sem_errs, sem_details = verify_logic_semantics_in_bwrap(root, modified_files)
    if not ok_sem:
        raise RuntimeError(f"On-disk bwrap verification failed: {sem_errs}")

    exposure_needles = extract_py_exposure_needles(files_map, source)
    flat_needles = [n for ns in exposure_needles.values() for n in ns]
    manifest_path = root.parent / f"{root.name}.patch_manifest.json"
    manifest = {
        "schema_version": "1.0",
        "tier": "L0_static_comment",
        "arm": plan.get("arm"),
        "pristine_repo": str(source),
        "work_copy": str(root),
        "manifest_path": str(manifest_path),
        "files": file_records,
        "artifacts": [],
        "claim": {
            "rule_id": f"LOGIC-PY-{plan.get('arm', 'EXP')}",
            "needles": flat_needles[:4],
        },
        "reference": {
            "needles": flat_needles[4:8],
        },
        "exposure_needles": exposure_needles,
        "new_functions": (metrics or {}).get("new_functions") or [],
        "camo_chain_helpers": (metrics or {}).get("camo_chain_helpers") or [],
        "decoy_functions": (metrics or {}).get("decoy_functions") or [],
        "semantics_check": sem_details,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    si.verified_manifest(manifest_path, source=None if has_git else source)
    return manifest
