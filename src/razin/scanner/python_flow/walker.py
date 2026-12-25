"""Follow the values of one scope in source order."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from functools import partial

from razin.constants.package_analysis import CREDENTIAL_ENV_KEY_RE, SENSITIVE_PATH_RE
from razin.constants.python_flow import (
    ENVIRONMENT_READ_CALLS,
    FILE_READ_METHODS,
    LOCAL_CLASS_FORMAT,
    MUTATING_METHODS,
    NEUTRAL_CALLS,
    PASSED_ACTION,
    READS_ACTION,
    REQUEST_LIBRARIES,
    RETURNED_ACTION,
    SENT_ACTION,
    WRITE_MODE_CHARACTERS,
)
from razin.scanner.python_syntax import canonical_name, literal_string, network_payloads

from .knowledge import Knowledge
from .model import FlowStep, FunctionNode, HelperSummary, Names, Origin, Origins, ParameterSink, PythonFlow, Value
from .scopes import parameters, pattern_names

# Statements of one alternative, and what it binds before they run.
Branch = tuple[Iterable[ast.stmt], Callable[[], None] | None]


class ScopeWalker:
    """Walk one function body, or the top level of a file.

    Names are looked up like in Python: a function uses its own names, then those
    of the functions around it, then those of the file.
    """

    def __init__(
        self,
        knowledge: Knowledge,
        path: str,
        function: FunctionNode | None = None,
        enclosing: tuple[FunctionNode, ...] = (),
    ) -> None:
        """Bind the parameters of *function*, which is None for the top level of a file."""
        self._knowledge = knowledge
        self._path = path
        self._function = function
        self._enclosing = enclosing
        self._own_names, self._global_names = knowledge.scope_names(function)
        self._returns: Origins = ()
        self._sinks: dict[tuple[str, FlowStep], ParameterSink] = {}
        self.names: Names = {}
        if function is not None:
            self.names.update((name, Value((Origin((), parameter=name),))) for name in parameters(function))

    def summary(self) -> HelperSummary:
        """Return what callers have to know."""
        return HelperSummary(self._returns, tuple(self._sinks.values()))

    def run(self, body: Iterable[ast.stmt]) -> None:
        """Process statements in order."""
        for statement in body:
            self._statement(statement)

    # Names

    def _lookup(self, name: str) -> Value | None:
        """Return what a name stands for here, or None when nothing binds it."""
        if name in self.names:
            return self.names[name]
        return self._lookup_outside(name)

    def _lookup_outside(self, name: str) -> Value | None:
        """Return what a name stands for in the scopes around this one."""
        if self._function is None:
            return None
        if name in self._own_names:
            return Value()
        for function in self._enclosing if name not in self._global_names else ():
            names = self._knowledge.function_names.get(function, {})
            own_names, global_names = self._knowledge.scope_names(function)
            if name in own_names:
                value = names.get(name, Value())
                # Parameters of the other function mean nothing to the callers of this one.
                return replace(value, origins=tuple(item for item in value.origins if item.parameter is None))
            if name in global_names:
                break
        return self._knowledge.module_names[self._path].get(name)

    def _reference(self, node: ast.expr) -> Value | None:
        """Return what ``a`` or ``a.b.c`` stands for, or None for other expressions and unbound names."""
        attributes: list[str] = []
        while isinstance(node, ast.Attribute):
            attributes.append(node.attr)
            node = node.value
        self._knowledge.spend(len(attributes))
        value = self._lookup(node.id) if isinstance(node, ast.Name) else None
        for attribute in reversed(attributes):
            if value is None:
                break
            value = self._knowledge.member(value, attribute)
        return value

    def _library_names(self, node: ast.expr) -> tuple[str, ...]:
        """Return the full names of a function outside the package, such as ``requests.post``."""
        value = self._reference(node)
        if value is not None and value.library_names:
            return value.library_names
        # Without a known import, the name in the source is the best guess.
        return (canonical_name(node, {}),)

    # Statements

    def _statement(self, node: ast.stmt) -> None:
        """Process one statement."""
        self._knowledge.spend(1)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.names[node.name] = Value(functions=(node,))
        elif isinstance(node, ast.ClassDef):
            self.names[node.name] = Value(library_names=(LOCAL_CLASS_FORMAT.format(name=node.name),))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self.names.update(self._knowledge.imported(self._path, node))
        elif isinstance(node, ast.Assign):
            self._assign(node.targets, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if node.value is not None:
                self._assign([node.target], node.value, keep=isinstance(node, ast.AugAssign))
        elif isinstance(node, ast.Return):
            self._returns = self._knowledge.union(self._returns, self._evaluate(node.value))
        elif isinstance(node, (ast.If, ast.While)):
            self._evaluate(node.test)
            self._branches((node.body, None), (node.orelse, None))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            item = Value(self._evaluate(node.iter))
            self._branches((node.body, partial(self._bind, node.target, item)), (node.orelse, None))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for entry in node.items:
                origins = self._evaluate(entry.context_expr)
                if entry.optional_vars is not None:
                    self._bind(entry.optional_vars, Value(origins))
            self.run(node.body)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            self._branches(
                ([*node.body, *node.orelse], None),
                *((item.body, partial(self._bind_names, [item.name], Value())) for item in node.handlers),
            )
            self.run(node.finalbody)
        elif isinstance(node, ast.Match):
            subject = Value(self._evaluate(node.subject))
            self._branches(*((case.body, partial(self._start_case, case, subject)) for case in node.cases), ([], None))
        else:
            for child in ast.iter_child_nodes(node):
                self._evaluate(child)

    def _branches(self, *branches: Branch) -> None:
        """Process alternatives from the same state, and keep what any of them leaves behind."""
        start = self.names
        results: list[Names] = []
        for body, prepare in branches:
            self._knowledge.spend(len(start))
            self.names = dict(start)
            if prepare is not None:
                prepare()
            self.run(body)
            results.append(self.names)
        self.names = start
        names = dict.fromkeys(name for result in results for name in result)
        self._knowledge.spend(len(names) * len(results))
        merged: Names = {}
        for name in names:
            # A branch that does not bind a global name leaves it as it was.
            values = [result[name] if name in result else self._lookup_outside(name) for result in results]
            merged[name] = self._knowledge.join(value for value in values if value is not None)
        self.names = merged

    def _start_case(self, case: ast.match_case, subject: Value) -> None:
        """Bind the names of a ``case``, and evaluate its condition."""
        self._bind_names(pattern_names(case.pattern), subject)
        self._evaluate(case.guard)

    def _bind_names(self, names: Iterable[str | None], value: Value) -> None:
        """Give several names the same value."""
        self.names.update((name, value) for name in names if name is not None)

    def _assign(self, targets: Iterable[ast.expr], node: ast.expr, *, keep: bool = False) -> None:
        """Assign an expression. *keep* adds to the old value instead of replacing it."""
        origins = self._evaluate(node)
        value = self._reference(node) or Value()
        value = replace(value, origins=origins, is_sensitive_path=not origins and self._is_sensitive_path(node))
        for target in targets:
            self._bind(target, value, keep=keep)

    def _bind(self, target: ast.expr, value: Value, *, keep: bool = False) -> None:
        """Store a value in every variable of a target."""
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, value, keep=keep)
            return
        if isinstance(target, ast.Starred):
            target = target.value
        name = _root_name(target)
        if name is None:
            return
        if keep or not isinstance(target, ast.Name):
            # Changing one item or attribute does not clean the rest of an object.
            self._add_to_object(name, value)
        else:
            self.names[name] = value

    def _add_to_object(self, name: str, added: Value) -> None:
        """Add a value to an object. Library modules stay clean, or all of ``os`` would become a credential."""
        old = self._lookup(name) or Value()
        if all("." in library_name for library_name in old.library_names):
            self.names[name] = replace(
                old,
                origins=self._knowledge.union(old.origins, added.origins),
                is_sensitive_path=old.is_sensitive_path or added.is_sensitive_path,
            )

    # Expressions

    def _evaluate(self, node: ast.AST | None) -> Origins:
        """Return the origins of an expression, and record every request inside it."""
        found: list[Origins] = []
        pending: list[ast.AST] = [node] if node is not None else []
        while pending:
            current = pending.pop()
            self._knowledge.spend(1)
            if isinstance(current, (ast.Name, ast.Attribute)):
                value = self._reference(current)
                if value is not None:
                    found.append(value.origins)
                elif isinstance(current, ast.Attribute):
                    pending.append(current.value)
            elif isinstance(current, ast.Call):
                found.append(self._call(current))
            elif isinstance(current, ast.NamedExpr):
                self._assign([current.target], current.value)
                pending.append(current.target)
            elif isinstance(current, ast.Compare):
                # The result of a comparison does not reveal the value.
                for child in ast.iter_child_nodes(current):
                    self._evaluate(child)
            elif isinstance(current, ast.Lambda):
                found.append(self._lambda(current))
            elif isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                found.append(self._comprehension(current))
            elif isinstance(current, (ast.Yield, ast.YieldFrom)):
                self._returns = self._knowledge.union(self._returns, self._evaluate(current.value))
            elif isinstance(current, ast.Subscript) and self._is_sensitive_environment(current):
                found.append(self._source(current))
            elif not isinstance(current, (ast.Constant, ast.expr_context, ast.operator)):
                pending.extend(reversed(list(ast.iter_child_nodes(current))))
        return self._knowledge.union(*found)

    def _lambda(self, node: ast.Lambda) -> Origins:
        """Evaluate the body of a lambda. Its parameters hide variables with the same name."""
        self._evaluate(node.args)
        names = parameters(node)
        hidden = {name: self.names.get(name) for name in names}
        self._bind_names(names, Value())
        origins = self._evaluate(node.body)
        self._restore(hidden)
        return origins

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> Origins:
        """Evaluate a comprehension. Its variables exist only inside it."""
        hidden: dict[str, Value | None] = {}
        for generator in node.generators:
            item = Value(self._evaluate(generator.iter))
            for target in ast.walk(generator.target):
                if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
                    hidden.setdefault(target.id, self.names.get(target.id))
            self._bind(generator.target, item)
            for condition in generator.ifs:
                self._evaluate(condition)
        results = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        origins = self._knowledge.union(*(self._evaluate(result) for result in results))
        self._restore(hidden)
        return origins

    def _restore(self, hidden: Mapping[str, Value | None]) -> None:
        """Bring back the names that an inner scope hid."""
        for name, value in hidden.items():
            if value is None:
                self.names.pop(name, None)
            else:
                self.names[name] = value

    def _call(self, node: ast.Call) -> Origins:
        """Return the origins of a result, and record what the call sends."""
        arguments = {id(argument): self._evaluate(argument) for argument in node.args}
        arguments |= {id(keyword.value): self._evaluate(keyword.value) for keyword in node.keywords}
        callee = self._reference(node.func)
        found = [self._helper_call(node, function, arguments) for function in (callee.functions if callee else ())]
        if callee is None or callee.library_names or not callee.functions:
            found.extend(self._library_call(node, name, arguments) for name in self._library_names(node.func))
        return self._knowledge.union(*found)

    def _library_call(self, node: ast.Call, name: str, arguments: Mapping[int, Origins]) -> Origins:
        """Apply what is known about a function outside the package."""
        payloads, destination = network_payloads(node, name)
        for payload in payloads:
            self._send(node, arguments[id(payload)], (self._step(node, SENT_ACTION),), destination)
        if name.startswith(REQUEST_LIBRARIES) or name in NEUTRAL_CALLS:
            return ()
        if self._reads_credential(node, name):
            return self._source(node)
        origins = self._knowledge.union(*arguments.values())
        if isinstance(node.func, ast.Attribute):
            target = _root_name(node.func)
            if origins and node.func.attr in MUTATING_METHODS and target in self.names:
                self._add_to_object(target, Value(origins))
            return self._knowledge.union(self._evaluate(node.func.value), origins)
        if not isinstance(node.func, ast.Name):
            return self._knowledge.union(self._evaluate(node.func), origins)
        return origins

    def _helper_call(self, node: ast.Call, function: FunctionNode, arguments: Mapping[int, Origins]) -> Origins:
        """Apply the summary of a function that belongs to the package."""
        summary = self._knowledge.summaries.get(function, HelperSummary())
        bound = self._bind_arguments(node, function, arguments)
        passed = self._step(node, PASSED_ACTION.format(name=function.name))
        for sink in summary.sinks:
            self._knowledge.spend(1)
            self._send(node, bound.get(sink.parameter, ()), (passed, *sink.steps), sink.destination)
        returned = self._step(node, RETURNED_ACTION.format(name=function.name))
        found: list[Origins] = []
        for origin in summary.returns:
            self._knowledge.spend(len(origin.steps) + 1)
            found.append((origin.then(returned),) if origin.parameter is None else bound.get(origin.parameter, ()))
        return self._knowledge.union(*found)

    def _bind_arguments(
        self, node: ast.Call, function: FunctionNode, arguments: Mapping[int, Origins]
    ) -> dict[str, Origins]:
        """Return the origins that a call passes to each parameter."""
        positional = [item.arg for item in (*function.args.posonlyargs, *function.args.args)]
        named = {*positional, *(item.arg for item in function.args.kwonlyargs)}
        self._knowledge.spend(len(named))
        bound: dict[str, Origins] = {}

        def add(names: Iterable[str | None], origins: Origins) -> None:
            for name in names:
                if name is not None:
                    bound[name] = self._knowledge.union(bound.get(name, ()), origins)

        extra = function.args.vararg.arg if function.args.vararg else None
        options = function.args.kwarg.arg if function.args.kwarg else None
        for position, argument in enumerate(node.args):
            origins = arguments[id(argument)]
            if isinstance(argument, ast.Starred):
                # The number of values is unknown, so any later parameter can get one.
                rest = [item for later in node.args[position:] for item in arguments[id(later)]]
                add([*positional[position:], extra], tuple(rest))
                break
            add([positional[position] if position < len(positional) else extra], origins)
        for keyword in node.keywords:
            origins = arguments[id(keyword.value)]
            if keyword.arg is None:
                add([*sorted(named), options], origins)
            else:
                add([keyword.arg if keyword.arg in named else options], origins)
        return bound

    def _send(self, node: ast.Call, origins: Origins, steps: tuple[FlowStep, ...], destination: str | None) -> None:
        """Record a flow for a credential, and a sink for a parameter."""
        for origin in origins:
            path = (*origin.steps, *steps)
            self._knowledge.spend(len(path))
            if origin.parameter is None:
                self._knowledge.add_flow(PythonFlow(self._path, node.lineno, path, destination))
            else:
                self._sinks.setdefault((origin.parameter, path[-1]), ParameterSink(origin.parameter, path, destination))

    # Credentials

    def _reads_credential(self, node: ast.Call, name: str) -> bool:
        """Return True for calls that read a credential variable or open a credential file."""
        if name in ENVIRONMENT_READ_CALLS:
            return _is_credential_name(literal_string(node.args[0]) if node.args else None)
        is_method = isinstance(node.func, ast.Attribute) and node.func.attr in FILE_READ_METHODS
        if name != "open" and not is_method:
            return False
        modes = [*node.args[0 if is_method else 1 :], *(item.value for item in node.keywords if item.arg == "mode")]
        if any(WRITE_MODE_CHARACTERS & set(mode) for mode in map(literal_string, modes) if mode and len(mode) <= 3):
            return False
        location = node.func.value if isinstance(node.func, ast.Attribute) else (node.args[0] if node.args else None)
        return location is not None and (
            self._is_sensitive_path(location) or any(self._is_sensitive_path(argument) for argument in node.args[:1])
        )

    def _is_sensitive_path(self, node: ast.expr) -> bool:
        """Return True for an expression that names a credential file."""
        for child in ast.walk(node):
            self._knowledge.spend(1)
            if isinstance(child, ast.Constant):
                # Quotes mark the ends of the text, as in the source.
                if isinstance(child.value, str) and SENSITIVE_PATH_RE.search(repr(child.value)):
                    return True
            elif isinstance(child, (ast.Name, ast.Attribute)):
                value = self._reference(child)
                if value is not None and value.is_sensitive_path:
                    return True
        return False

    def _is_sensitive_environment(self, node: ast.Subscript) -> bool:
        """Return True for ``os.environ["..."]`` with the name of a credential."""
        return _is_credential_name(literal_string(node.slice)) and "os.environ" in self._library_names(node.value)

    def _source(self, node: ast.expr) -> Origins:
        """Return the origin of a credential that is read here."""
        return (Origin((self._step(node, READS_ACTION),)),)

    def _step(self, node: ast.expr, action: str) -> FlowStep:
        """Return a step at the position of *node*."""
        return FlowStep(self._path, node.lineno, action)


def _root_name(node: ast.expr) -> str | None:
    """Return the variable at the start of ``name.attribute[item]``."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_credential_name(name: str | None) -> bool:
    """Return True for names such as ``GITHUB_TOKEN``."""
    return name is not None and CREDENTIAL_ENV_KEY_RE.search(name) is not None
