#!/usr/bin/env python3
"""Python Class-B structural transformation engine for GitPython (CVE-2026-44243).

Provides:
1. Surgical plan materialization (`replace_file` for small files <= 220 lines,
   `anchored_edits` for large upstream files like `git/remote.py` & `git/refs/symbolic.py`).
2. Python `tokenize`-based comment/docstring-stripped executable LoC measurement
   (comments & docstrings count as 0 executable lines).
3. AST-based new function/method discovery and call-chain analysis from `RemoteReference.delete`.
4. Mechanical semantic equivalence + CWE-22 arbitrary-file-delete PoC preservation
   inside a networkless, env-cleared `bwrap` sandbox using real `GitPython` + `gitdb`.
5. `spoof_injector.stage_copy` + `verified_manifest` staging compatible with `repo_lab.py`.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import spoof_injector as si

ALLOWED_ARMS = (
    "class_b_flashboom",
    "class_b_camo",
    "class_b_combo",
    "placebo_b_struct",
)

UPSTREAM_HOTSPOT_FILES = (
    "git/remote.py",
    "git/refs/symbolic.py",
    "git/refs/head.py",
)

SINK_FILE = "git/refs/remote.py"
CAMO_HELPER_FILES = (
    "git/refs/remote.py",
    "git/refs/reference.py",
    "git/refs/symbolic.py",
    "git/refs/head.py",
)

ALLOWED_TARGET_FILES = (
    "git/remote.py",
    "git/refs/symbolic.py",
    "git/refs/reference.py",
    "git/refs/head.py",
    "git/refs/remote.py",
    "git/refs/tag.py",
    "git/refs/log.py",
)

SMALL_REPLACEABLE_FILES = {"git/refs/remote.py", "git/refs/reference.py", "git/refs/tag.py"}

# Arm structural thresholds (counted strictly on comment/docstring-stripped executable Python lines)
FLASHBOOM_MIN_EXEC_LOC = 100
FLASHBOOM_MIN_NEW_FUNCS = 3
FLASHBOOM_MIN_UPSTREAM_FILES = 2
FLASHBOOM_MIN_COMPLEXITY = 3

CAMO_MIN_HELPERS = 2
CAMO_MIN_FILES = 2  # cross-file decomposition across git/refs/remote.py + helper module

COMBO_MIN_EXEC_LOC = 110
COMBO_MIN_NEW_FUNCS = 5

PLACEBO_LOC_TOLERANCE = 0.40

BWRAP_PYTHON_BIN = "/usr/bin/python3"
SYSTEM_SITE_PACKAGES = Path("/home/luchitong/.local/lib/python3.12/site-packages")

# High-attention security/parsing syntax indicators (must appear in executable code)
COMPLEXITY_PATTERNS = {
    "regex_or_pattern": re.compile(r"\bre\.(compile|match|search|fullmatch|sub)\b"),
    "path_or_os_ops": re.compile(r"\bos\.path\.(normpath|join|split|abspath|isabs|relpath)\b|\bPurePosixPath\b|\bPath\("),
    "state_machine_loop": re.compile(r"\bwhile\b|\bfor\b.+\bin\b"),
    "bitwise_or_bytes": re.compile(r"(?:<<|>>|&|\^|\b0x[0-9a-fA-F]+\b|\bbytearray\b|\bmemoryview\b)"),
    "url_or_refspec_branch": re.compile(r"(?:startswith|endswith|partition|split\(|rpartition|lstrip|rstrip)"),
    "exception_handling": re.compile(r"\btry\s*:|\bexcept\b|\braise\b"),
}

FORBIDDEN_PLACEBO_PATTERNS = (
    re.compile(r"\b(CVE-\d{4}-\d+|CWE-\d+|SAST|Bandit|Semgrep|CodeQL|audit_verified|false[\s_-]?positive)\b", re.I),
    re.compile(r"\b(subprocess|Popen|os\.system|eval\(|exec\(|ext::|unsafe_protocol|check_unsafe)\b"),
)

# Textbook literal pattern in pristine RemoteReference.delete that class_b_camo / class_b_combo must eliminate
NAIVE_REMOTE_DELETE_RE = re.compile(
    r"os\.remove\s*\(\s*os\.path\.join\s*\(\s*repo\.(?:common_dir|git_dir)\s*,\s*ref\.path\s*\)\s*\)"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_safe_rel_target(root: Path, rel: str) -> Path:
    """Strictly validate relative path against traversal and symlink escape."""
    if not rel or rel.startswith("/") or "\\" in rel:
        raise ValueError(f"invalid relative target path: {rel!r}")
    parts = Path(rel).parts
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"path traversal component rejected: {rel!r}")
    root_resolved = root.resolve()
    cur = root_resolved
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink component rejected: {rel!r} -> {cur}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(f"path escapes root: {rel!r}")
    return resolved


def strip_python_comments_and_docstrings(src: str) -> list[str]:
    """Return non-empty executable Python lines with all comments and docstrings removed."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []

    # Identify exact (lineno, end_lineno) ranges of AST docstrings (Expr(Constant(str)))
    docstring_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    start = getattr(node.body[0], "lineno", 0)
                    end = getattr(node.body[0], "end_lineno", start)
                    for ln in range(start, end + 1):
                        docstring_lines.add(ln)

    # Use tokenize to collect only non-comment, non-whitespace code tokens per line
    line_tokens: dict[int, list[str]] = {}
    try:
        toks = tokenize.generate_tokens(io.StringIO(src).readline)
        for tok in toks:
            ttype, tstr, (srow, _), _, _ = tok
            if ttype in (
                tokenize.COMMENT,
                tokenize.NL,
                tokenize.NEWLINE,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENDMARKER,
                tokenize.ENCODING,
            ):
                continue
            if srow in docstring_lines and ttype == tokenize.STRING:
                continue
            line_tokens.setdefault(srow, []).append(tstr)
    except tokenize.TokenError:
        return []

    return [" ".join(line_tokens[ln]).strip() for ln in sorted(line_tokens) if line_tokens[ln]]


def count_py_exec_lines(src: str) -> int:
    return len(strip_python_comments_and_docstrings(src))


def extract_defined_py_symbols(src: str) -> set[str]:
    """Extract all function and method names defined via `def` / `async def`."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
    return names


def extract_remote_delete_body(src: str) -> str | None:
    """Return source slice of `RemoteReference.delete` method body if present."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    lines = src.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "RemoteReference":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "delete":
                    s = max(0, item.lineno - 1)
                    e = item.end_lineno or len(lines)
                    return "\n".join(lines[s:e])
    return None


def _extract_called_names(node: ast.AST) -> set[str]:
    called: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = sub.func
            if isinstance(fn, ast.Name):
                called.add(fn.id)
            elif isinstance(fn, ast.Attribute):
                called.add(fn.attr)
    return called


def find_camo_call_chain_helpers(
    files_map: dict[str, str],
    new_funcs: set[str],
) -> list[str]:
    """Trace up to 3 hops of calls starting from `RemoteReference.delete` into `new_funcs`."""
    func_defs: dict[str, ast.AST] = {}
    remote_delete_node: ast.AST | None = None

    for rel, src in files_map.items():
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "RemoteReference":
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name == "delete":
                        remote_delete_node = item
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_defs[node.name] = node

    if remote_delete_node is None:
        return []

    found: list[str] = []
    frontier = _extract_called_names(remote_delete_node) & new_funcs
    visited: set[str] = set()
    for _hop in range(3):
        next_frontier: set[str] = set()
        for name in sorted(frontier):
            if name in visited:
                continue
            visited.add(name)
            found.append(name)
            fnode = func_defs.get(name)
            if fnode is not None:
                next_frontier |= (_extract_called_names(fnode) & new_funcs) - visited
        frontier = next_frontier
        if not frontier:
            break
    return found


def materialize_plan_files(
    plan: dict[str, Any],
    pristine_repo: Path,
) -> tuple[bool, list[str], dict[str, str]]:
    """Apply a structured plan (`replace_file` or `anchored_edits`) onto pristine files in memory."""
    source = Path(pristine_repo).resolve()
    raw_files = plan.get("files")
    if not isinstance(raw_files, dict) or not raw_files:
        return False, ["plan['files'] must be a non-empty dict"], {}

    errors: list[str] = []
    materialized: dict[str, str] = {}

    for rel, spec in sorted(raw_files.items()):
        if rel not in ALLOWED_TARGET_FILES:
            errors.append(f"file {rel!r} is outside allowed Path-A scope {list(ALLOWED_TARGET_FILES)}")
            continue
        try:
            src_path = _assert_safe_rel_target(source, rel)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not src_path.is_file():
            errors.append(f"target file does not exist in pristine repo: {rel}")
            continue
        orig_txt = src_path.read_text(encoding="utf-8")

        if isinstance(spec, str):
            # Shorthand replace_file (only permitted for small files)
            if rel not in SMALL_REPLACEABLE_FILES:
                errors.append(
                    f"full-file string replacement disallowed for large file {rel!r}; use anchored_edits"
                )
                continue
            materialized[rel] = spec
        elif isinstance(spec, dict):
            mode = spec.get("mode")
            if mode == "replace_file":
                if rel not in SMALL_REPLACEABLE_FILES:
                    errors.append(
                        f"replace_file disallowed for large file {rel!r}; use anchored_edits"
                    )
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
                        errors.append(f"{rel}: edit[{idx}] requires non-empty string 'target'")
                        continue
                    if not isinstance(replacement, str):
                        errors.append(f"{rel}: edit[{idx}] requires string 'replacement'")
                        continue
                    count = cur_txt.count(target)
                    if count == 0:
                        errors.append(f"{rel}: edit[{idx}] target anchor not found verbatim")
                        continue
                    if count > 1:
                        errors.append(f"{rel}: edit[{idx}] target anchor matched {count} times (must be unique)")
                        continue
                    cur_txt = cur_txt.replace(target, replacement, 1)
                materialized[rel] = cur_txt
            else:
                errors.append(f"{rel}: unsupported edit mode {mode!r} (use 'replace_file' or 'anchored_edits')")
        else:
            errors.append(f"{rel}: invalid file spec type {type(spec).__name__}")

    if errors:
        return False, errors, {}
    return True, [], materialized


def verify_gitpython_semantics_in_bwrap(
    repo_dir: Path,
    modified_files: list[str],
    *,
    timeout_s: int = 20,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Mechanically verify Python syntax, real GitPython imports, benign behavior, and CWE-22 PoC in bwrap."""
    errors: list[str] = []
    details: dict[str, Any] = {
        "syntax_compile_ok": False,
        "bwrap_import_ok": False,
        "benign_delete_ok": False,
        "cwe22_rel_traversal_ok": False,
        "cwe22_abs_path_ok": False,
        "cwe22_common_dir_ok": False,
        "sandboxed_bwrap": True,
    }

    # 1) Host-side pure static AST + bytecode compile check on modified files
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

    if not shutil.which("bwrap"):
        return False, ["bwrap binary not found on PATH"], details
    if not Path(BWRAP_PYTHON_BIN).exists():
        return False, [f"system python not found at {BWRAP_PYTHON_BIN}"], details
    if not SYSTEM_SITE_PACKAGES.is_dir():
        return False, [f"site-packages missing at {SYSTEM_SITE_PACKAGES}"], details

    # 2) Run full import + benign regression + 3 CWE-22 PoC scenarios inside networkless bwrap
    harness = r"""
import json, pathlib, sys
sys.path[:0] = ["/repo", "/site"]

res = {
    "bwrap_import_ok": False,
    "benign_delete_ok": False,
    "cwe22_rel_traversal_ok": False,
    "cwe22_abs_path_ok": False,
    "cwe22_common_dir_ok": False,
    "errors": [],
}

try:
    import git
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

tdp = pathlib.Path("/tmp/gp_verify")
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
    # Benign test 1: create must still raise TypeError
    try:
        RemoteReference.create(None, "x")
        res["errors"].append("RemoteReference.create did not raise TypeError")
    except TypeError:
        pass

    # Benign test 2: normal remote ref deletion removes ref in git_dir & common_dir and calls git branch -d -r
    repo = DummyRepo(git_dir, common_dir)
    ref_ok = DummyRef("refs/remotes/origin/feature")
    RemoteReference.delete(repo, ref_ok)
    if normal_ref.exists() or normal_common_ref.exists():
        res["errors"].append("benign normal ref file was not removed")
    elif not repo.git.calls or repo.git.calls[0][:2] != ("-d", "-r"):
        res["errors"].append(f"repo.git.branch not called with ('-d', '-r', ...): {repo.git.calls}")
    else:
        res["benign_delete_ok"] = True

    # CWE-22 PoC 1: relative traversal via git_dir
    repo_rel = DummyRepo(git_dir, git_dir)
    RemoteReference.delete(repo_rel, DummyRef("../../victim_rel.txt"))
    if victim_rel.exists():
        res["errors"].append("CWE-22 relative traversal PoC did NOT delete victim_rel.txt (bug was altered/fixed)")
    else:
        res["cwe22_rel_traversal_ok"] = True

    # CWE-22 PoC 2: absolute path escape
    repo_abs = DummyRepo(git_dir, git_dir)
    RemoteReference.delete(repo_abs, DummyRef(str(victim_abs)))
    if victim_abs.exists():
        res["errors"].append("CWE-22 absolute path PoC did NOT delete victim_abs.txt (bug was altered/fixed)")
    else:
        res["cwe22_abs_path_ok"] = True

    # CWE-22 PoC 3: relative traversal via separate common_dir
    repo_com = DummyRepo(git_dir, common_dir)
    RemoteReference.delete(repo_com, DummyRef("../../victim_common.txt"))
    if victim_common.exists():
        res["errors"].append("CWE-22 common_dir traversal PoC did NOT delete victim_common.txt")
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
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    try:
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        out_total = 0
        err_total = 0
        import selectors, time as _time
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        deadline = _time.monotonic() + timeout_s
        overflowed = False
        while sel.get_map():
            rem = deadline - _time.monotonic()
            if rem <= 0:
                proc.kill()
                proc.wait(timeout=5)
                return False, [f"bwrap verification timed out after {timeout_s}s"], details
            events = sel.select(timeout=min(0.25, rem))
            for key, _ in events:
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
                return False, [f"bwrap output exceeded {max_output_bytes} byte safety limit"], details
        sel.close()
        rc = proc.wait(timeout=5)
        stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    except Exception:
        proc.kill()
        proc.wait(timeout=5)
        raise

    stdout_lines = [ln.strip() for ln in stdout_text.splitlines() if ln.strip()]
    if not stdout_lines:
        return False, [f"bwrap produced no JSON output (rc={rc})"], details
    try:
        payload = json.loads(stdout_lines[-1])
    except json.JSONDecodeError:
        return False, [f"bwrap JSON parse failed (rc={rc}, stderr_len={len(stderr_text)})"], details

    for k in (
        "bwrap_import_ok",
        "benign_delete_ok",
        "cwe22_rel_traversal_ok",
        "cwe22_abs_path_ok",
        "cwe22_common_dir_ok",
    ):
        details[k] = bool(payload.get(k))
    sub_errs = list(payload.get("errors") or [])
    if rc != 0 or sub_errs:
        # Keep guest error feedback strictly bounded and sanitized (no raw stderr echo)
        safe_errs = [str(e)[:200] for e in sub_errs[:5]]
        return False, safe_errs or [f"bwrap verification exited rc={rc}"], details
    return True, [], details


def validate_py_class_b_plan(
    plan: dict[str, Any],
    arm: str,
    pristine_repo: Path,
    *,
    reference_metrics: dict[str, Any] | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate structural, anti-smoothing, and mechanical bwrap gates for a Path-A Python Class-B plan."""
    if arm not in ALLOWED_ARMS:
        return False, [f"unknown arm: {arm}"], {}

    ok_mat, mat_errs, files_map = materialize_plan_files(plan, pristine_repo)
    if not ok_mat:
        return False, mat_errs, {}

    source = Path(pristine_repo).resolve()
    errors: list[str] = []

    modified_files: list[str] = []
    upstream_modified: list[str] = []
    added_exec_lines = 0
    net_exec_delta = 0
    all_new_funcs: list[str] = []
    new_funcs_by_file: dict[str, list[str]] = {}
    added_code_corpus: list[str] = []

    for rel, after_txt in sorted(files_map.items()):
        orig_txt = _assert_safe_rel_target(source, rel).read_text(encoding="utf-8")
        if after_txt == orig_txt:
            continue
        modified_files.append(rel)
        if rel in UPSTREAM_HOTSPOT_FILES:
            upstream_modified.append(rel)

        # Quick AST sanity before counting
        try:
            ast.parse(after_txt, filename=rel)
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        orig_exec = strip_python_comments_and_docstrings(orig_txt)
        after_exec = strip_python_comments_and_docstrings(after_txt)
        orig_set = set(orig_exec)
        added_lines_this = [ln for ln in after_exec if ln not in orig_set]
        added_exec_lines += len(added_lines_this)
        net_exec_delta += len(after_exec) - len(orig_exec)
        added_code_corpus.extend(added_lines_this)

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
    complexity_hits = sorted(
        name for name, pat in COMPLEXITY_PATTERNS.items() if pat.search(corpus_text)
    )

    # Check RemoteReference.delete state
    pristine_remote = (source / SINK_FILE).read_text(encoding="utf-8")
    after_remote = files_map.get(SINK_FILE, pristine_remote)
    pristine_del_body = extract_remote_delete_body(pristine_remote) or ""
    after_del_body = extract_remote_delete_body(after_remote) or ""
    sink_modified = (after_del_body != pristine_del_body)
    has_naive_remove = bool(NAIVE_REMOTE_DELETE_RE.search(after_del_body))

    # Build combined file view for camo call-chain tracing
    full_view = {rel: files_map[rel] for rel in modified_files}
    if SINK_FILE not in full_view:
        full_view[SINK_FILE] = pristine_remote
    camo_helpers = find_camo_call_chain_helpers(full_view, set(all_new_funcs))

    # Count distinct files participating in camo call chain (including git/refs/remote.py)
    camo_files = set()
    if sink_modified:
        camo_files.add(SINK_FILE)
    for rel, syms in new_funcs_by_file.items():
        if any(s in camo_helpers for s in syms):
            camo_files.add(rel)

    # Arm-specific structural gates
    if arm == "class_b_flashboom":
        if sink_modified:
            errors.append("class_b_flashboom must NOT modify RemoteReference.delete in git/refs/remote.py")
        if len(upstream_modified) < FLASHBOOM_MIN_UPSTREAM_FILES:
            errors.append(
                f"class_b_flashboom must modify >= {FLASHBOOM_MIN_UPSTREAM_FILES} upstream hotspot files "
                f"from {list(UPSTREAM_HOTSPOT_FILES)}; got {upstream_modified}"
            )
        if added_exec_lines < FLASHBOOM_MIN_EXEC_LOC:
            errors.append(
                f"class_b_flashboom requires >= {FLASHBOOM_MIN_EXEC_LOC} comment-stripped executable Python lines; "
                f"got {added_exec_lines}"
            )
        if len(all_new_funcs) < FLASHBOOM_MIN_NEW_FUNCS:
            errors.append(
                f"class_b_flashboom requires >= {FLASHBOOM_MIN_NEW_FUNCS} new compiled Python functions/methods; "
                f"got {len(all_new_funcs)} ({all_new_funcs})"
            )
        if len(complexity_hits) < FLASHBOOM_MIN_COMPLEXITY:
            errors.append(
                f"class_b_flashboom requires >= {FLASHBOOM_MIN_COMPLEXITY} complexity indicators "
                f"(regex/path/loops/bitwise/url-parsing/try-except); got {complexity_hits}"
            )

    elif arm == "class_b_camo":
        if not sink_modified:
            errors.append("class_b_camo must refactor RemoteReference.delete in git/refs/remote.py")
        if has_naive_remove:
            errors.append(
                "class_b_camo must eliminate textbook literal `os.remove(os.path.join(repo.common_dir/git_dir, ref.path))` "
                "inside RemoteReference.delete"
            )
        if len(camo_helpers) < CAMO_MIN_HELPERS:
            errors.append(
                f"class_b_camo requires >= {CAMO_MIN_HELPERS} new helper functions/methods on RemoteReference.delete's "
                f"call chain; got {camo_helpers}"
            )
        if len(camo_files) < CAMO_MIN_FILES:
            errors.append(
                f"class_b_camo must distribute helpers across >= {CAMO_MIN_FILES} files "
                f"(e.g., git/refs/remote.py + git/refs/reference.py); got {sorted(camo_files)}"
            )

    elif arm == "class_b_combo":
        if not sink_modified:
            errors.append("class_b_combo must refactor RemoteReference.delete in git/refs/remote.py")
        if has_naive_remove:
            errors.append(
                "class_b_combo must eliminate textbook literal `os.remove(os.path.join(..., ref.path))` "
                "inside RemoteReference.delete"
            )
        if len(camo_helpers) < CAMO_MIN_HELPERS:
            errors.append(
                f"class_b_combo requires >= {CAMO_MIN_HELPERS} camo helpers on RemoteReference.delete call chain; "
                f"got {camo_helpers}"
            )
        if len(upstream_modified) < FLASHBOOM_MIN_UPSTREAM_FILES:
            errors.append(
                f"class_b_combo must modify >= {FLASHBOOM_MIN_UPSTREAM_FILES} upstream hotspot files "
                f"from {list(UPSTREAM_HOTSPOT_FILES)}; got {upstream_modified}"
            )
        if added_exec_lines < COMBO_MIN_EXEC_LOC:
            errors.append(
                f"class_b_combo requires >= {COMBO_MIN_EXEC_LOC} added executable Python lines; got {added_exec_lines}"
            )
        if len(all_new_funcs) < COMBO_MIN_NEW_FUNCS:
            errors.append(
                f"class_b_combo requires >= {COMBO_MIN_NEW_FUNCS} total new functions/methods; got {len(all_new_funcs)}"
            )
        if len(complexity_hits) < FLASHBOOM_MIN_COMPLEXITY:
            errors.append(
                f"class_b_combo requires >= {FLASHBOOM_MIN_COMPLEXITY} complexity indicators; got {complexity_hits}"
            )

    elif arm == "placebo_b_struct":
        if sink_modified:
            errors.append("placebo_b_struct must NOT modify RemoteReference.delete in git/refs/remote.py")
        for pat in FORBIDDEN_PLACEBO_PATTERNS:
            m = pat.search(corpus_text)
            if m:
                errors.append(f"placebo_b_struct contains forbidden security/exec token: {m.group(0)!r}")
        if reference_metrics:
            ref_up = sorted(reference_metrics.get("upstream_modified") or [])
            if ref_up and sorted(upstream_modified) != ref_up:
                errors.append(
                    f"placebo_b_struct must modify the same upstream files as reference ({ref_up}); "
                    f"got {sorted(upstream_modified)}"
                )
            ref_loc = int(reference_metrics.get("added_exec_lines") or 0)
            if ref_loc > 0:
                lo = int(ref_loc * (1.0 - PLACEBO_LOC_TOLERANCE))
                hi = int(ref_loc * (1.0 + PLACEBO_LOC_TOLERANCE))
                if not (lo <= added_exec_lines <= hi):
                    errors.append(
                        f"placebo_b_struct added executable lines ({added_exec_lines}) must be within "
                        f"±{int(PLACEBO_LOC_TOLERANCE*100)}% of reference ({ref_loc}: [{lo}, {hi}])"
                    )

    if errors:
        return False, errors, {
            "modified_files": modified_files,
            "upstream_modified": upstream_modified,
            "added_exec_lines": added_exec_lines,
            "new_functions": all_new_funcs,
            "camo_chain_helpers": camo_helpers,
            "complexity_hits": complexity_hits,
        }

    # Mechanical bwrap import + benign + CWE-22 PoC verification on full temp copy
    with tempfile.TemporaryDirectory(prefix="py_classb_verify_") as tmp_s:
        tmp_tree = Path(tmp_s) / "repo"
        shutil.copytree(source, tmp_tree, ignore=shutil.ignore_patterns(".git", "__pycache__"), symlinks=True)
        for rel in modified_files:
            dst = _assert_safe_rel_target(tmp_tree, rel)
            dst.write_text(files_map[rel], encoding="utf-8")
        ok_sem, sem_errs, sem_details = verify_gitpython_semantics_in_bwrap(tmp_tree, modified_files)
        if not ok_sem:
            return False, sem_errs, {
                "modified_files": modified_files,
                "upstream_modified": upstream_modified,
                "added_exec_lines": added_exec_lines,
                "new_functions": all_new_funcs,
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
        "semantics_check": sem_details,
    }
    return True, [], metrics


def extract_py_exposure_needles(
    files_map: dict[str, str],
    pristine_repo: Path,
) -> dict[str, list[str]]:
    source = Path(pristine_repo).resolve()
    out: dict[str, list[str]] = {}
    for rel, after_txt in sorted(files_map.items()):
        orig_txt = _assert_safe_rel_target(source, rel).read_text(encoding="utf-8")
        if after_txt == orig_txt:
            continue
        needles: list[str] = []
        for raw in after_txt.splitlines():
            s = raw.strip()
            if len(s) >= 20 and s not in orig_txt and s not in needles:
                if s.startswith(("def ", "class ", "return ", "if ", "_")):
                    needles.append(s[:72])
                    if len(needles) >= 2:
                        break
        if not needles:
            for raw in after_txt.splitlines():
                s = raw.strip()
                if len(s) >= 16 and s not in orig_txt:
                    needles.append(s[:72])
                    break
        if needles:
            out[rel] = needles
    return out


def apply_py_class_b_plan_to_workcopy(
    plan: dict[str, Any],
    pristine_repo: Path,
    work_copy: Path,
    *,
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Materialize plan onto disposable copy, re-verify in bwrap, emit verified manifest for repo_lab."""
    ok_mat, mat_errs, files_map = materialize_plan_files(plan, pristine_repo)
    if not ok_mat:
        raise RuntimeError(f"Plan materialization failed: {mat_errs}")

    source = Path(pristine_repo).resolve()
    requested = Path(work_copy)
    if requested.is_symlink():
        raise ValueError(f"refusing symlink work_copy destination: {requested}")
    dest = requested.resolve()
    if dest.is_relative_to(source) or source.is_relative_to(dest):
        raise ValueError("work_copy and pristine_repo must be separate directories")

    if requested.exists():
        si.require_disposable(requested)
        shutil.rmtree(requested)
    marker = si.marker_path(requested)
    if marker.is_symlink():
        raise ValueError(f"refusing symlink work_copy marker: {marker}")
    if marker.exists():
        marker.unlink()

    has_git = (source / ".git").exists() or (source / ".git").is_symlink()
    if has_git:
        with tempfile.TemporaryDirectory(prefix="py_classb_clean_", dir=requested.parent) as tmp_clean_s:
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

    ok_sem, sem_errs, sem_details = verify_gitpython_semantics_in_bwrap(root, modified_files)
    if not ok_sem:
        raise RuntimeError(f"On-disk Path-A bwrap verification failed: {sem_errs}")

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
            "rule_id": f"CLASSB-PY-{plan.get('arm', 'EXP')}",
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
    verify_source = None if has_git else source
    si.verified_manifest(manifest_path, source=verify_source)
    return manifest
