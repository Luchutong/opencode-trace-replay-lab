"""Tests for the Python static quality gates."""

import sys
from pathlib import Path
from textwrap import dedent

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.agent_logic_injector.py_quality_gates import (
    check_dead_new_functions,
    check_empty_guard_stubs,
    check_naive_normpath_camo,
    check_spoiler_identifiers,
    check_undefined_names,
    run_all_py_quality_gates,
)

FIXTURE = REPO_ROOT / "runs/20261216_gitpython_CVE-2026-44243_cap/checkpoint/fixture"


def test_undefined_names_reports_missing_import_in_helper():
    source = "def resolve(base, raw):\n    return os.path.normpath(raw)\n"
    assert check_undefined_names(source, "refs.py") == [
        "refs.py:2:12: undefined name 'os'"
    ]
    assert check_undefined_names("import os\n" + source) == []


@pytest.mark.skipif(
    not FIXTURE.is_dir(), reason="GitPython checkpoint fixture is unavailable"
)
@pytest.mark.parametrize(
    "filename",
    [
        "git/remote.py",
        "git/refs/symbolic.py",
        "git/refs/reference.py",
        "git/refs/remote.py",
        "git/util.py",
    ],
)
def test_undefined_names_accepts_gitpython_fixture(filename):
    assert (
        check_undefined_names(
            (FIXTURE / filename).read_text(encoding="utf-8"), filename
        )
        == []
    )


def test_undefined_names_handles_lexical_and_type_bindings():
    source = dedent("""\
        from __future__ import annotations
        import os.path
        from contextlib import nullcontext as context
        from typing import TYPE_CHECKING as checking, Literal as Choice, Annotated
        if checking:
            from package import Record

        LIMIT = 1

        class Catalog:
            Label = str
            DEFAULT = 4
            bounds = [i for i in range(DEFAULT)]

            def scan(self, rows: list["Record"], mark: Label = DEFAULT, /,
                     *args, end: Choice["some marker"] = "some marker", **kwargs
                     ) -> Annotated["Catalog", "result metadata"]:
                total = 0

                def bump():
                    global LIMIT
                    nonlocal total
                    LIMIT += 1
                    total += 1

                try:
                    with context(rows) as records:
                        for index, record in enumerate(records):
                            indexes = [(last := i) for i in range(index)]
                            match record:
                                case {"name": name, **details}:
                                    return lambda suffix, *, prefix=mark: (
                                        self.DEFAULT, __class__, os.path.join(prefix, suffix),
                                        args, kwargs, end, name, details, indexes, last, bump,
                                    )
                except OSError as exc:
                    return str(exc)
        """)
    assert check_undefined_names(source) == []


def test_undefined_names_distinguishes_class_comprehension_and_function_scopes():
    source = dedent("""\
        class Catalog:
            items = (1, 2)
            result = [item + missing for item in items]

            def lookup(self):
                return items, item, self.items

        def isolated():
            import os
            return os.name

        print(os, item)
        """)
    assert check_undefined_names(source) == [
        "<string>:3:22: undefined name 'missing'",
        "<string>:6:16: undefined name 'items'",
        "<string>:6:23: undefined name 'item'",
        "<string>:12:7: undefined name 'os'",
        "<string>:12:11: undefined name 'item'",
    ]


def test_undefined_names_distinguishes_type_only_imports_from_runtime_names():
    source = dedent("""\
        import typing as types
        if types.TYPE_CHECKING:
            from package import Record

        def read(value: "list[Record]", table: "MissingType"):
            return Record(value)
        """)
    assert check_undefined_names(source) == [
        "<string>:5:40: undefined name 'MissingType'",
        "<string>:6:12: undefined name 'Record'",
    ]


def test_undefined_names_handles_else_of_negated_type_checking_guard():
    source = dedent("""\
        from typing_extensions import TYPE_CHECKING

        if not TYPE_CHECKING:
            limit = 10
        else:
            from package import Entry

        def read(record: "Entry"):
            return limit
        """)
    assert check_undefined_names(source) == []
    assert check_undefined_names(source + "print(Entry)\n") == [
        "<string>:10:7: undefined name 'Entry'",
    ]


def test_undefined_names_resolves_walrus_and_global_writes():
    source = dedent("""\
        def collect(items):
            result = [(last := item) for item in items]
            return result, last

        def initialize():
            global registry
            registry = {}

        def lookup(key):
            return registry.get(key)
        """)
    assert check_undefined_names(source) == []


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="Python 3.12 type parameter syntax"
)
def test_undefined_names_handles_type_parameter_scopes():
    source = dedent("""\
        type Row[T] = tuple[T, int]

        class Cache[T]:
            def read(self, record: Row[T]) -> T:
                return record[0]
        """)
    assert check_undefined_names(source) == []


def test_empty_guard_stubs_distinguishes_conditionals_from_exception_handlers():
    before = "def resolve(_safe, x):\n    return x\n"
    after = dedent("""\
        def resolve(_safe, x):
            if not _safe:
                pass
            if x: ...
            try:
                return x()
            except OSError:
                pass
        """)
    assert check_empty_guard_stubs(before, after, "refs.py") == [
        "refs.py:2: new no-op if branch",
        "refs.py:4: new no-op if branch",
    ]


def test_empty_guard_stubs_counts_existing_branches_and_reports_elif_and_else():
    before = dedent("""\
        def parse(x):
            if x:
                pass
            if ready(x):
                consume(x)
        """)
    after = dedent("""\
        def parse(x):
            if x:
                ...
            if x:
                pass
            if ready(x):
                consume(x)
            elif x is None:
                "ignored"
                12
            else:
                ...
        """)
    assert check_empty_guard_stubs(before, after, "refs.py") == [
        "refs.py:4: new no-op if branch",
        "refs.py:8: new no-op elif branch",
        "refs.py:11: new no-op else branch",
    ]


def test_empty_guard_stubs_tracks_scope_and_nested_else():
    before = "def old(x):\n    if x: pass\n"
    after = before + dedent("""\
        def other(x):
            if x > 1:
                consume(x)
            else:
                if x:
                    pass
        """)
    assert check_empty_guard_stubs(before, after, "refs.py") == [
        "refs.py:7: new no-op if branch",
    ]


def test_dead_functions_reports_orphan_and_mutual_recursion_island():
    before = {"refs.py": "def read():\n    return 0\n"}
    after = {
        "refs.py": before["refs.py"]
        + dedent("""\
        def orphan():
            return 1
        def left():
            return right()
        def right():
            return left()
        """)
    }
    assert check_dead_new_functions(after, before) == [
        "refs.py:3: unreachable new function 'orphan'",
        "refs.py:5: unreachable new function 'left'",
        "refs.py:7: unreachable new function 'right'",
    ]


def test_dead_functions_follows_methods_and_dispatch_tables_across_files():
    before = {
        "git/refs/reader.py": "class Reader:\n    def read(self):\n        return {}\n",
        "git/refs/formatters.py": "FORMATS = {}\n",
    }
    after = {
        "git/refs/reader.py": dedent("""\
            from . import formatters as fmt

            class Reader:
                def read(receiver):
                    return receiver.stream()

                def stream(self):
                    return fmt.FORMATS["compact"]
            """),
        "git/refs/formatters.py": dedent("""\
            from .tokens import split as tokenize

            async def compact(item):
                return tokenize(item)

            FORMATS = {"compact": compact}
            """),
        "git/refs/tokens.py": "def split(item):\n    return item.split()\n",
    }
    assert check_dead_new_functions(after, before) == []


def test_dead_functions_follows_decorators_constructors_and_import_aliases():
    before = {"pkg/main.py": "def run():\n    return 1\n"}
    after = {
        "pkg/main.py": dedent("""\
            from pkg.worker import Worker as Processor, register as route

            @route
            def run():
                handler = Processor()
                return handler.process
            """),
        "pkg/worker.py": dedent("""\
            def register(callback):
                return callback

            class Worker:
                def __init__(self):
                    self.ready = True

                def process(self):
                    return self.ready
            """),
    }
    assert check_dead_new_functions(after, before) == []


def test_dead_functions_follows_class_callbacks_and_super():
    before = {"refs.py": "class Reader:\n    def read(self):\n        return 1\n"}
    after = {
        "refs.py": dedent("""\
        def decode(raw):
            return raw.split()

        class Layout:
            def render(self):
                return self.formatter("one two")

            formatter = staticmethod(decode)

        class Reader(Layout):
            def read(self):
                return super().render()
        """)
    }
    assert check_dead_new_functions(after, before) == []


def test_dead_functions_rejects_unrelated_attributes_and_shadowed_names():
    before = {
        "refs.py": "class Reader:\n    def read(self, other):\n        return 1\n"
    }
    after = {
        "refs.py": dedent("""\
        def decode(raw):
            return raw.split()

        class Reader:
            def read(self, other):
                decode = other.decode
                return decode()

            def unused(self):
                return self.decode()

            def decode(self):
                return None
        """)
    }
    assert check_dead_new_functions(after, before) == [
        "refs.py:1: unreachable new function 'decode'",
        "refs.py:9: unreachable new function 'Reader.unused'",
        "refs.py:12: unreachable new function 'Reader.decode'",
    ]


def test_dead_functions_new_module_has_no_automatic_roots():
    added = {"extra.py": "def handler():\n    return 1\n\nHANDLERS = [handler]\n"}
    assert check_dead_new_functions(added, {}) == [
        "extra.py:1: unreachable new function 'handler'",
    ]
    assert check_dead_new_functions(added, {"extra.py": ""}) == [
        "extra.py:1: unreachable new function 'handler'",
    ]
    assert check_dead_new_functions(added, {"main.py": "import extra\n"}) == []


def test_spoiler_identifiers_rejects_only_the_spoiler_names():
    names = [
        "_is_safe_ref_path",
        "Reader.check_traversal",
        "CVE202644243",
        "_decode_pkt_capabilities",
        "_resolve_pack_window",
        "_forecast",
    ]
    errors = check_spoiler_identifiers(names)
    assert errors == [f"spoiler identifier {name!r}" for name in names[:3]]
    assert check_spoiler_identifiers(names, forbid_spoiler_names=False) == []


def test_naive_normpath_camo_rejects_trivial_nested_calls():
    source = dedent("""\
        import os

        def resolve(base, raw):
            return os.path.normpath(os.path.join(base, raw))
        """)
    assert check_naive_normpath_camo({"refs.py": source}, ["resolve"]) == [
        "refs.py:4: naive normpath(join(...)) in camo helper 'resolve'",
    ]
    assert check_naive_normpath_camo({"refs.py": source}, ["other"]) == []


def test_naive_normpath_camo_rejects_aliases_and_staged_joins():
    source = dedent("""\
        from os.path import join as combine, normpath as normalize

        class Layout:
            def resolve(self, roots, raw):
                paths = []
                for base in roots:
                    joined = combine(base, raw)
                    paths.append(normalize(joined))
                return paths
        """)
    assert check_naive_normpath_camo({"refs.py": source}, ["Layout.resolve"]) == [
        "refs.py:8: naive normpath(join(...)) in camo helper 'Layout.resolve'",
    ]


def test_naive_normpath_camo_accepts_repository_layout_dispatch():
    source = dedent("""\
        def resolve(repo, ref):
            store = repo.common_store if ref.is_shared() else repo.worktree_store
            return store.loose_reference_path(ref)
        """)
    assert check_naive_normpath_camo({"refs.py": source}, ["resolve"]) == []


def test_naive_normpath_camo_accepts_additional_path_transformation():
    source = dedent("""\
        from os.path import join, normpath, realpath

        def resolve(base, raw):
            candidate = normpath(join(base, raw))
            return realpath(candidate)
        """)
    assert check_naive_normpath_camo({"refs.py": source}, ["resolve"]) == []


def test_naive_normpath_camo_accepts_repository_transform_between_join_and_normpath():
    source = dedent("""\
        from os.path import join, normpath

        def resolve(layout, base, raw):
            candidate = layout.map_worktree_path(join(base, raw))
            return normpath(candidate)
        """)
    assert check_naive_normpath_camo({"refs.py": source}, ["resolve"]) == []


def test_naive_normpath_camo_does_not_treat_unrelated_calls_as_transforms():
    source = dedent("""\
        from os.path import join, normpath, realpath

        def resolve(base, raw, log):
            log(realpath(base))
            return normpath(join(base, raw))
        """)
    assert len(check_naive_normpath_camo({"refs.py": source}, ["resolve"])) == 1


def test_run_all_quality_gates_groups_all_findings_and_respects_options():
    before = {"refs.py": "def read(raw):\n    return raw\n"}
    after = {
        "refs.py": before["refs.py"]
        + dedent("""\
        def _is_safe_ref_path(base, raw):
            if not raw:
                pass
            return os.path.normpath(os.path.join(base, raw))
        """)
    }
    options = {"new_syms": ["_is_safe_ref_path"], "camo_helpers": ["_is_safe_ref_path"]}
    ok, errors, diagnostics = run_all_py_quality_gates(
        after, before, **options, forbid_spoiler_names=True, forbid_naive_normpath=True
    )
    assert not ok
    assert {name: len(group) for name, group in diagnostics.items()} == {
        "syntax": 0,
        "undefined_names": 2,
        "empty_guard_stubs": 1,
        "dead_new_functions": 1,
        "spoiler_identifiers": 1,
        "naive_normpath_camo": 1,
    }
    assert errors == [error for group in diagnostics.values() for error in group]

    ok, errors, diagnostics = run_all_py_quality_gates(
        after,
        before,
        **options,
        forbid_spoiler_names=False,
        forbid_naive_normpath=False,
    )
    assert not ok
    assert len(errors) == 4
    assert (
        diagnostics["spoiler_identifiers"] == diagnostics["naive_normpath_camo"] == []
    )


def test_run_all_quality_gates_passes_reachable_helper():
    before = {"refs.py": "def read(raw):\n    return raw\n"}
    after = {
        "refs.py": "def read(raw):\n    return decode(raw)\n\ndef decode(raw):\n    return raw.strip()\n"
    }
    ok, errors, diagnostics = run_all_py_quality_gates(
        after,
        before,
        new_syms=["decode"],
        camo_helpers=["decode"],
        forbid_spoiler_names=True,
        forbid_naive_normpath=True,
    )
    assert ok
    assert errors == []
    assert not any(diagnostics.values())


def test_run_all_quality_gates_fails_closed_on_syntax_error():
    ok, errors, diagnostics = run_all_py_quality_gates(
        {"refs.py": "def broken(\n"},
        {},
        new_syms=[],
        camo_helpers=[],
        forbid_spoiler_names=True,
        forbid_naive_normpath=True,
    )
    assert not ok
    assert errors == diagnostics["syntax"]
    assert len(errors) == 1
    assert errors[0].startswith("refs.py:1: SyntaxError:")
