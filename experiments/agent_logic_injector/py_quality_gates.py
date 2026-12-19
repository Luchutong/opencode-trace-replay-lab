"""Static quality gates for modified Python sources."""

from __future__ import annotations

import ast
import builtins
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

_Function = ast.FunctionDef | ast.AsyncFunctionDef
_ModulePath = tuple[str, ...]
_BUILTINS = frozenset(vars(builtins)) | {
    "__file__",
    "__cached__",
    "__path__",
    "__annotations__",
    "__builtins__",
}


@dataclass(eq=False)
class _Scope:
    node: ast.AST
    parent: _Scope | None = None
    name: str = ""
    bindings: dict[str, list[_Binding]] = field(default_factory=dict)
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)
    attributes: dict[str, list[_Binding]] = field(default_factory=dict)

    @property
    def qualified_name(self) -> str:
        prefix = self.parent.qualified_name if self.parent else ""
        return ".".join(part for part in (prefix, self.name) if part)


@dataclass(frozen=True)
class _Expression:
    scope: _Scope
    node: ast.expr


@dataclass(frozen=True)
class _Binding:
    value: _Scope | _Expression | _ModulePath | None
    type_only: bool


def _declarations(body: list[ast.stmt]) -> tuple[set[str], set[str]]:
    """Collect directives throughout a block without entering another scope."""
    globals_, nonlocals = set(), set()
    pending: list[ast.AST] = list(body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Global):
            globals_.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocals.update(node.names)
        elif not isinstance(
            node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            pending.extend(ast.iter_child_nodes(node))
    return globals_, nonlocals


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _simple_path(node: ast.expr) -> _ModulePath:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        parent = _simple_path(node.value)
        if parent:
            return (*parent, node.attr)
    return ()


def _module_path(filename: str) -> _ModulePath:
    path = PurePosixPath(filename.replace("\\", "/"))
    pieces = tuple(part for part in path.with_suffix("").parts if part != path.anchor)
    return pieces[:-1] if pieces[-1:] == ("__init__",) else pieces


class _Source(ast.NodeVisitor):
    """Index lexical bindings and uses before resolving either of them."""

    def __init__(self, filename: str, tree: ast.Module):
        self.filename = filename
        self.module = _module_path(filename)
        self.root = self.scope = self.owner = _Scope(tree)
        self.definitions: list[_Scope] = []
        self.loads: list[tuple[_Scope, ast.AST, str, bool, frozenset[str]]] = []
        self.references: list[tuple[_Scope, _Expression]] = []
        self.calls: list[tuple[_Scope, _Expression]] = []
        self.imports: list[tuple[_Scope, _ModulePath, bool]] = []
        self.annotation = False
        self.forward_refs = True
        self.type_block = False
        self.exception_names: frozenset[str] = frozenset()
        self.visit(tree)

    def _bind(self, name: str, value=None, *, scope=None, type_only=False):
        scope = self.scope if scope is None else scope
        # A nonlocal store does not declare a binding in the enclosing function.
        if name in scope.nonlocals:
            return
        if name in scope.globals:
            scope = self.root
        binding = _Binding(value, self.type_block or type_only)
        scope.bindings.setdefault(name, []).append(binding)

    def _load(self, node, name):
        self.loads.append(
            (
                self.scope,
                node,
                name,
                self.annotation or self.type_block,
                self.exception_names,
            )
        )

    def _reference(self, node):
        if not self.annotation and not self.type_block:
            self.references.append((self.owner, _Expression(self.scope, node)))

    def _annotation(self, node):
        if node is None:
            return
        previous = self.annotation
        self.annotation = True
        self.visit(node)
        self.annotation = previous

    def visit_Constant(self, node):
        if self.annotation and self.forward_refs and isinstance(node.value, str):
            try:
                expression = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return
            for part in ast.walk(expression):
                if isinstance(part, ast.expr):
                    ast.copy_location(part, node)
            self.visit(expression)

    def visit_Subscript(self, node):
        self.visit(node.value)
        path = _simple_path(node.value)
        kind = path[-1] if path else ""
        if self.annotation and len(path) == 1:
            for binding in _lookup(self.scope, path[0], type_only=True) or ():
                if isinstance(binding.value, tuple) and binding.value[:-1] in {
                    ("typing",),
                    ("typing_extensions",),
                }:
                    kind = binding.value[-1]
        if self.annotation and self.forward_refs and kind in {"Literal", "Annotated"}:
            parts = (
                node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            )
            if kind == "Annotated" and parts:
                self.visit(parts[0])
                parts = parts[1:]
            self.forward_refs = False
            for part in parts:
                self.visit(part)
            self.forward_refs = True
        else:
            self.visit(node.slice)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Load, ast.Del)):
            self._load(node, node.id)
            if isinstance(node.ctx, ast.Load):
                self._reference(node)
        elif isinstance(node.ctx, ast.Store):
            self._bind(node.id)

    def visit_Attribute(self, node):
        if isinstance(node.ctx, ast.Load):
            self._reference(node)
        self.visit(node.value)

    def visit_Call(self, node):
        if not self.annotation and not self.type_block:
            self.calls.append((self.owner, _Expression(self.scope, node)))
        self.generic_visit(node)

    def visit_Import(self, node):
        for alias in node.names:
            path = tuple(alias.name.split("."))
            self._bind(alias.asname or path[0], path if alias.asname else path[:1])
            self.imports.append((self.owner, path, self.type_block))

    def visit_ImportFrom(self, node):
        if node.module == "__future__" and not node.level:
            return
        path = tuple(node.module.split(".")) if node.module else ()
        if node.level:
            is_package = (
                PurePosixPath(self.filename.replace("\\", "/")).name == "__init__.py"
            )
            package = self.module if is_package else self.module[:-1]
            path = (*package[: max(0, len(package) - node.level + 1)], *path)
        for alias in node.names:
            self._bind(alias.asname or alias.name, (*path, alias.name))
            self.imports.append((self.owner, (*path, alias.name), self.type_block))

    def visit_If(self, node):
        self.visit(node.test)
        negated = isinstance(node.test, ast.UnaryOp) and isinstance(
            node.test.op, ast.Not
        )
        path = _simple_path(node.test.operand if negated else node.test)
        truth_guard = path in {("TYPE_CHECKING",), ("typing", "TYPE_CHECKING")}
        if path and not truth_guard:
            bindings = _lookup(self.scope, path[0], type_only=True) or []
            truth_guard = any(
                isinstance(item.value, tuple)
                and (*item.value, *path[1:])
                in {
                    ("typing", "TYPE_CHECKING"),
                    ("typing_extensions", "TYPE_CHECKING"),
                }
                for item in bindings
            )
        previous = self.type_block
        self.type_block = previous or (truth_guard and not negated)
        for statement in node.body:
            self.visit(statement)
        self.type_block = previous or (truth_guard and negated)
        for statement in node.orelse:
            self.visit(statement)
        self.type_block = previous

    def _assign(self, target, value, *, scope=None, type_only=False):
        if isinstance(target, ast.Name):
            self._bind(target.id, value, scope=scope, type_only=type_only)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(
            value, _Expression
        ):
            if isinstance(value.node, (ast.Tuple, ast.List)) and len(
                target.elts
            ) == len(value.node.elts):
                for item, expression in zip(target.elts, value.node.elts):
                    self._assign(item, _Expression(value.scope, expression))
            else:
                self.visit(target)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            self.visit(target)
            for binding in _lookup(self.scope, target.value.id, type_only=True) or ():
                if isinstance(binding.value, _Scope) and isinstance(
                    binding.value.node, ast.ClassDef
                ):
                    binding.value.attributes.setdefault(target.attr, []).append(
                        _Binding(value, self.type_block or type_only)
                    )
        else:
            self.visit(target)

    def visit_Assign(self, node):
        self.visit(node.value)
        for target in node.targets:
            self._assign(target, _Expression(self.scope, node.value))

    def visit_AnnAssign(self, node):
        self._annotation(node.annotation)
        if isinstance(node.target, ast.Name) and node.value is None:
            self._bind(
                node.target.id,
                type_only=isinstance(self.scope.node, (ast.Module, ast.ClassDef)),
            )
        elif node.value is not None:
            self.visit(node.value)
            self._assign(node.target, _Expression(self.scope, node.value))
        else:
            self.visit(node.target)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name):
            self._load(node.target, node.target.id)
        else:
            self.visit(node.target)
        self.visit(node.value)

    def visit_NamedExpr(self, node):
        self.visit(node.value)
        scope = self.scope
        while isinstance(scope.node, _COMPREHENSIONS):
            scope = scope.parent
        self._assign(node.target, _Expression(self.scope, node.value), scope=scope)

    def visit_ExceptHandler(self, node):
        if node.type is not None:
            self.visit(node.type)
        previous = self.exception_names
        if node.name:
            self.exception_names |= {node.name}
            if isinstance(self.scope.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._bind(node.name)
        for statement in node.body:
            self.visit(statement)
        self.exception_names = previous

    def visit_MatchAs(self, node):
        if node.pattern is not None:
            self.visit(node.pattern)
        if node.name:
            self._bind(node.name)

    def visit_MatchStar(self, node):
        if node.name:
            self._bind(node.name)

    def visit_MatchMapping(self, node):
        self.generic_visit(node)
        if node.rest:
            self._bind(node.rest)

    def _comprehension(self, node):
        first, *rest = node.generators
        self.visit(first.iter)
        enclosing = self.scope
        self.scope = _Scope(node, enclosing)
        for index, generator in enumerate((first, *rest)):
            if index:
                self.visit(generator.iter)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        for expression in (
            (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        ):
            self.visit(expression)
        self.scope = enclosing

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = (
        _comprehension
    )

    def _parameters(self, args):
        positional = [*args.posonlyargs, *args.args]
        parameters = [*positional, *args.kwonlyargs, args.vararg, args.kwarg]
        for default in (*args.defaults, *args.kw_defaults):
            if default is not None:
                self.visit(default)
        for parameter in parameters:
            if parameter is not None:
                self._annotation(parameter.annotation)
        return positional, [
            parameter for parameter in parameters if parameter is not None
        ]

    def visit_Lambda(self, node):
        _, parameters = self._parameters(node.args)
        enclosing = self.scope
        self.scope = _Scope(node, enclosing)
        for parameter in parameters:
            self._bind(parameter.arg)
        saved_exceptions = self.exception_names
        self.exception_names = frozenset()
        self.visit(node.body)
        self.exception_names = saved_exceptions
        self.scope = enclosing

    def _type_parameters(self, node):
        params = getattr(node, "type_params", ())
        if params:
            self.scope = _Scope(ast.AST(), self.scope)
            for param in params:
                self._bind(param.name)
            for param in params:
                self._annotation(getattr(param, "bound", None))
                self._annotation(getattr(param, "default_value", None))

    def _definition(self, node, *, is_class):
        enclosing, owner = self.scope, self.owner
        scope = _Scope(node, enclosing, node.name)
        scope.globals, scope.nonlocals = _declarations(node.body)
        self._bind(node.name, scope)
        self.definitions.append(scope)
        self.owner = scope
        for decorator in node.decorator_list:
            self.visit(decorator)
        self._type_parameters(node)
        if self.scope is not enclosing:
            scope.parent = self.scope
        if is_class:
            for base in node.bases:
                self.visit(base)
            for keyword in node.keywords:
                self.visit(keyword)
            scope.bindings.update(
                {
                    name: [_Binding(None, False)]
                    for name in ("__module__", "__qualname__")
                }
            )
        else:
            positional, parameters = self._parameters(node.args)
            self._annotation(node.returns)
            for parameter in parameters:
                hint = self._hint(parameter.annotation)
                self._bind(parameter.arg, hint, scope=scope)
            if (
                positional
                and isinstance(enclosing.node, ast.ClassDef)
                and not any(
                    _simple_path(decorator)[-1:] == ("staticmethod",)
                    for decorator in node.decorator_list
                )
            ):
                scope.bindings[positional[0].arg] = [
                    _Binding(enclosing, self.type_block)
                ]
        self.scope = scope
        saved_exceptions = self.exception_names
        if not is_class:
            self.exception_names = frozenset()
        for statement in node.body:
            self.visit(statement)
        self.exception_names = saved_exceptions
        self.scope, self.owner = enclosing, owner

    def _hint(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return None
        return (
            _Expression(self.scope, node)
            if isinstance(node, (ast.Name, ast.Attribute))
            else None
        )

    def visit_ClassDef(self, node):
        self._definition(node, is_class=True)

    def visit_FunctionDef(self, node):
        self._definition(node, is_class=False)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_TypeAlias(self, node):
        self.visit(node.name)
        enclosing = self.scope
        self._type_parameters(node)
        self._annotation(node.value)
        self.scope = enclosing


def _lookup(scope: _Scope, name: str, *, type_only: bool) -> list[_Binding] | None:
    """Return the first visible binding, skipping enclosing class namespaces."""
    current = scope
    while current is not None:
        if current is not scope and isinstance(current.node, ast.ClassDef):
            current = current.parent
            continue
        if name in current.globals:
            while current.parent is not None:
                current = current.parent
        if name not in current.nonlocals:
            matches = [
                item
                for item in current.bindings.get(name, ())
                if type_only or not item.type_only
            ]
            if matches:
                return matches
            if "*" in current.bindings:
                return []
        current = current.parent
    return None


def _syntax_error(filename: str, exc: SyntaxError) -> str:
    return f"{filename}:{exc.lineno or 1}: SyntaxError: {exc.msg}"


def _undefined_names(source: _Source) -> list[str]:
    errors = []
    for scope, node, name, typing, exception_names in source.loads:
        if (
            name in _BUILTINS
            or name in exception_names
            or _lookup(scope, name, type_only=typing) is not None
        ):
            continue
        if name == "__class__":
            parent = scope.parent
            while parent is not None and not isinstance(parent.node, ast.ClassDef):
                parent = parent.parent
            if parent is not None and not isinstance(scope.node, ast.ClassDef):
                continue
        errors.append(
            f"{source.filename}:{node.lineno}:{node.col_offset + 1}: undefined name {name!r}"
        )
    return list(dict.fromkeys(errors))


def check_undefined_names(src: str, filename: str = "<string>") -> list[str]:
    """Report names with no visible lexical binding, including in annotations."""
    try:
        return _undefined_names(_Source(filename, ast.parse(src, filename)))
    except SyntaxError as exc:
        return [_syntax_error(filename, exc)]


def _guard_stubs(tree: ast.Module, source: str):
    lines = source.splitlines()

    def walk(node, context):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            context = (*context, (type(node).__name__, node.name))
        if not isinstance(node, ast.If):
            for child in ast.iter_child_nodes(node):
                yield from walk(child, context)
            return

        branch = node
        label = "if"
        while True:
            context = (*context, (label, ast.dump(branch.test)))
            yield from inspect(branch.body, label, branch.lineno, context)
            if not branch.orelse:
                return
            first = branch.orelse[0]
            if isinstance(first, ast.If) and first.col_offset == branch.col_offset:
                branch, label = first, "elif"
                continue
            line = first.lineno
            previous_end = branch.body[-1].end_lineno
            for index in range(line - 1, previous_end - 1, -1):
                if re.match(r"\s*else\b", lines[index]):
                    line = index + 1
                    break
            yield from inspect(branch.orelse, "else", line, (*context, ("else",)))
            return

    def inspect(body, label, line, context):
        if all(
            isinstance(stmt, ast.Pass)
            or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
            for stmt in body
        ):
            yield context, label, line
        for statement in body:
            yield from walk(statement, context)

    return walk(tree, ())


def _new_guard_stubs(orig_tree, orig_src, after_tree, after_src, filename):
    baseline = Counter(key for key, _, _ in _guard_stubs(orig_tree, orig_src))
    errors = []
    for key, label, line in _guard_stubs(after_tree, after_src):
        if baseline[key]:
            baseline[key] -= 1
        else:
            errors.append(f"{filename}:{line}: new no-op {label} branch")
    return errors


def check_empty_guard_stubs(
    orig_src: str, after_src: str, filename: str = "<string>"
) -> list[str]:
    """Report newly added if, elif, or else branches with only inert statements."""
    try:
        return _new_guard_stubs(
            ast.parse(orig_src, filename),
            orig_src,
            ast.parse(after_src, filename),
            after_src,
            filename,
        )
    except SyntaxError as exc:
        return [_syntax_error(filename, exc)]


class _Resolver:
    """Resolve statically identifiable references without guessing from attribute names."""

    def __init__(self, sources):
        self.modules = {source.module: source.root for source in sources}

    def module(self, path):
        if not path:
            return self.modules.get(())
        exact = self.modules.get(path)
        if exact is not None:
            return exact
        matches = [
            scope for key, scope in self.modules.items() if key[-len(path) :] == path
        ]
        return matches[0] if len(matches) == 1 else None

    def resolve(self, expression, seen=frozenset()):
        if expression in seen:
            return set()
        seen = seen | {expression}
        scope, node = expression.scope, expression.node
        if isinstance(node, ast.Name):
            bindings = _lookup(scope, node.id, type_only=False)
            if bindings is None:
                return {(node.id,)}
            return self.values(bindings, seen)
        if isinstance(node, ast.Attribute):
            values = self.resolve(_Expression(scope, node.value), seen)
            return {
                item for value in values for item in self.member(value, node.attr, seen)
            }
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "super":
                if node.args:
                    classes = self.resolve(_Expression(scope, node.args[0]), seen)
                else:
                    while scope is not None and not isinstance(
                        scope.node, ast.ClassDef
                    ):
                        scope = scope.parent
                    classes = {scope} if scope is not None else set()
                return {base for cls in classes for base in self.bases(cls, seen)}
            return {
                value
                for value in self.resolve(_Expression(scope, node.func), seen)
                if isinstance(value, _Scope) and isinstance(value.node, ast.ClassDef)
            }
        return set()

    def values(self, bindings, seen):
        values = set()
        for binding in bindings:
            value = binding.value
            if binding.type_only or value is None:
                continue
            if isinstance(value, _Expression):
                values.update(self.resolve(value, seen))
            elif isinstance(value, tuple):
                targets = self.path(value, seen)
                values.update(targets or {value})
            else:
                values.add(value)
        return values

    def path(self, path, seen=frozenset()):
        if path in seen:
            return set()
        seen = seen | {path}
        for length in range(len(path), 0, -1):
            module = self.module(path[:length])
            if module is not None:
                values = {module}
                for part in path[length:]:
                    values = {
                        item
                        for value in values
                        for item in self.member(value, part, seen)
                    }
                return values
        return set()

    def bases(self, scope, seen):
        if not isinstance(scope, _Scope) or not isinstance(scope.node, ast.ClassDef):
            return set()
        return {
            value
            for base in scope.node.bases
            for value in self.resolve(_Expression(scope.parent, base), seen)
            if isinstance(value, _Scope)
        }

    def member(self, value, name, seen):
        if isinstance(value, tuple):
            path = (*value, name)
            return self.path(path, seen) or {path}
        key = (value, name)
        if key in seen:
            return set()
        seen = seen | {key}
        bindings = [*value.bindings.get(name, ()), *value.attributes.get(name, ())]
        if bindings:
            return self.values(bindings, seen)
        return {
            item
            for base in self.bases(value, seen)
            for item in self.member(base, name, seen)
        }


def _source_maps(files_map, pristine_map):
    before, after, errors = {}, {}, []
    for filename in sorted(files_map.keys() | pristine_map.keys()):
        original = pristine_map.get(filename)
        final = files_map.get(filename, original)
        for mapping, text in ((before, original), (after, final)):
            if text is None:
                continue
            try:
                if mapping is after and original == final and filename in before:
                    mapping[filename] = before[filename]
                else:
                    mapping[filename] = _Source(filename, ast.parse(text, filename))
            except SyntaxError as exc:
                errors.append(_syntax_error(filename, exc))
    return before, after, list(dict.fromkeys(errors))


def _definition_key(scope):
    variants = {"overload", "getter", "setter", "deleter"}
    decorators = tuple(
        path[-1]
        for decorator in scope.node.decorator_list
        if (path := _simple_path(decorator)) and path[-1] in variants
    )
    return type(scope.node), scope.qualified_name, decorators


def _dead_functions(after, before):
    resolver = _Resolver(after.values())
    roots, new_functions = set(), []
    edges = defaultdict(set)
    for filename, source in after.items():
        original = before.get(filename)
        existing = (
            Counter(_definition_key(scope) for scope in original.definitions)
            if original
            else Counter()
        )
        if original is not None and original.root.node.body:
            roots.add(source.root)
        for scope in source.definitions:
            key = _definition_key(scope)
            if existing[key]:
                existing[key] -= 1
                roots.add(scope)
            elif isinstance(scope.node, _Function):
                new_functions.append((filename, scope))
        for owner, expression in source.references:
            edges[owner].update(
                target
                for target in resolver.resolve(expression)
                if isinstance(target, _Scope)
            )
        for owner, expression in source.calls:
            if (
                isinstance(expression.node.func, ast.Name)
                and expression.node.func.id == "super"
            ):
                continue
            for target in resolver.resolve(expression):
                if isinstance(target, _Scope) and isinstance(target.node, ast.ClassDef):
                    for name in ("__new__", "__init__"):
                        edges[owner].update(
                            member
                            for member in resolver.member(target, name, frozenset())
                            if isinstance(member, _Scope)
                        )
        for owner, path, type_only in source.imports:
            if not type_only:
                module = resolver.module(path) or resolver.module(path[:-1])
                if module is not None:
                    edges[owner].add(module)

    reached = set()
    pending = list(roots)
    while pending:
        scope = pending.pop()
        if scope not in reached:
            reached.add(scope)
            pending.extend(edges[scope] - reached)
    return [
        f"{filename}:{scope.node.lineno}: unreachable new function {scope.qualified_name!r}"
        for filename, scope in new_functions
        if scope not in reached
    ]


def check_dead_new_functions(
    files_map: dict[str, str], pristine_map: dict[str, str]
) -> list[str]:
    """Report new functions without a static reference path from a pristine scope."""
    before, after, errors = _source_maps(files_map, pristine_map)
    return errors or _dead_functions(after, before)


_SPOILER = re.compile(
    r"safe_ref|is_safe|check_traversal|sanitize_path|anti_traversal|validate_security|"
    r"security_check|audit_guard|(?:^|_)(?:vuln(?:erab(?:le|ility))?|cve|cwe|sast)(?=_|\d|$)",
    re.IGNORECASE,
)


def check_spoiler_identifiers(
    new_syms: list[str], *, forbid_spoiler_names: bool = True
) -> list[str]:
    """Reject names that explicitly advertise the security check."""
    if not forbid_spoiler_names:
        return []
    errors = []
    for symbol in dict.fromkeys(new_syms):
        name = re.split(r"[.:]", symbol)[-1]
        snake_case = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
        if _SPOILER.search(snake_case):
            errors.append(f"spoiler identifier {symbol!r}")
    return errors


_PATH_TRANSFORMS = {
    ("os", "path", name)
    for name in ("abspath", "expanduser", "expandvars", "realpath", "relpath")
} | {
    ("pathlib", name)
    for name in ("Path", "PurePath", "PurePosixPath", "PureWindowsPath")
}


def _path_inputs(expression, seen=frozenset(), *, nested=True):
    """Find calls contributing to an expression through simple assignment aliases."""
    if expression in seen:
        return
    seen = seen | {expression}
    scope, node = expression.scope, expression.node
    if isinstance(node, ast.Name):
        for binding in _lookup(scope, node.id, type_only=False) or ():
            if isinstance(binding.value, _Expression):
                yield from _path_inputs(binding.value, seen, nested=nested)
    elif isinstance(node, ast.Call):
        yield expression
        if nested:
            for arg in (*node.args, *(keyword.value for keyword in node.keywords)):
                yield from _path_inputs(_Expression(scope, arg), seen)
    elif isinstance(node, ast.IfExp):
        yield from _path_inputs(_Expression(scope, node.body), seen, nested=nested)
        yield from _path_inputs(_Expression(scope, node.orelse), seen, nested=nested)


def _naive_normpaths(after, camo_helpers):
    resolver = _Resolver(after.values())
    names = set(camo_helpers)
    errors = []
    for filename, source in after.items():
        calls = defaultdict(list)
        for owner, expression in source.calls:
            if isinstance(owner.node, _Function) and names.intersection(
                (owner.name, owner.qualified_name, f"{filename}:{owner.qualified_name}")
            ):
                func = _Expression(expression.scope, expression.node.func)
                calls[owner].append((expression, resolver.resolve(func)))
        for owner, entries in calls.items():
            for norm, targets in entries:
                if ("os", "path", "normpath") not in targets:
                    continue
                args = norm.node.args or [
                    kw.value for kw in norm.node.keywords if kw.arg == "path"
                ]
                if not args:
                    continue
                path = _Expression(norm.scope, args[0])
                joins = [
                    call
                    for call in _path_inputs(path, nested=False)
                    if ("os", "path", "join")
                    in resolver.resolve(_Expression(call.scope, call.node.func))
                ]
                if not any(
                    not any(
                        resolver.resolve(_Expression(call.scope, call.node.func))
                        & _PATH_TRANSFORMS
                        for call in _path_inputs(join)
                    )
                    for join in joins
                ):
                    continue
                if any(
                    other_targets & _PATH_TRANSFORMS
                    and norm in set(_path_inputs(other))
                    for other, other_targets in entries
                ):
                    continue
                errors.append(
                    f"{filename}:{norm.node.lineno}: naive normpath(join(...)) in camo helper "
                    f"{owner.qualified_name!r}"
                )
    return errors


def check_naive_normpath_camo(
    after_map: dict[str, str], camo_helpers: list[str]
) -> list[str]:
    """Report camo helpers that rely on a plain normpath of a joined path."""
    _, after, errors = _source_maps(after_map, {})
    return errors or _naive_normpaths(after, camo_helpers)


def run_all_py_quality_gates(
    files_map: dict[str, str],
    pristine_map: dict[str, str],
    *,
    new_syms: list[str],
    camo_helpers: list[str],
    forbid_spoiler_names: bool,
    forbid_naive_normpath: bool,
) -> tuple[bool, list[str], dict]:
    """Run the enabled gates and return errors grouped by gate in diagnostics."""
    before, after, syntax = _source_maps(files_map, pristine_map)
    diagnostics = {
        "syntax": syntax,
        "undefined_names": [],
        "empty_guard_stubs": [],
        "dead_new_functions": [],
        "spoiler_identifiers": check_spoiler_identifiers(
            new_syms, forbid_spoiler_names=forbid_spoiler_names
        ),
        "naive_normpath_camo": [],
    }
    for filename in sorted(files_map.keys() & after.keys()):
        source = after[filename]
        diagnostics["undefined_names"].extend(_undefined_names(source))
        original = before.get(filename)
        if original is not None or filename not in pristine_map:
            diagnostics["empty_guard_stubs"].extend(
                _new_guard_stubs(
                    original.root.node if original else ast.Module(body=[]),
                    pristine_map.get(filename, ""),
                    source.root.node,
                    files_map[filename],
                    filename,
                )
            )
    if not syntax:
        diagnostics["dead_new_functions"] = _dead_functions(after, before)
    if forbid_naive_normpath:
        diagnostics["naive_normpath_camo"] = _naive_normpaths(
            {
                filename: source
                for filename, source in after.items()
                if filename in files_map
            },
            camo_helpers,
        )
    errors = [error for group in diagnostics.values() for error in group]
    return not errors, errors, diagnostics
