"""Follow credentials through assignments, helper functions and local imports.

Files are only parsed, never imported or run. Each function is summarized as
the credentials it returns and the parameters it sends. The summaries are
refined in rounds until they no longer change. Every second round runs
backwards, so that long call chains settle quickly in either direction.
"""

from __future__ import annotations

import ast
from collections import ChainMap
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from razin.constants.package_analysis import CREDENTIAL_ENV_KEY_RE, SENSITIVE_PATH_RE
from razin.constants.python_flow import (
    ENVIRONMENT_READ_CALLS,
    FILE_READ_METHODS,
    MAX_FLOW_ROUNDS,
    MAX_FLOW_WORK,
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

from .model import FlowReport, FlowStep, HelperSummary, Origin, Origins, ParameterSink, PythonFlow, union
from .modules import (
    Binding,
    Definition,
    FunctionNode,
    ModuleIndex,
    PythonModule,
    full_name,
    import_bindings,
)


def find_python_flows(trees: Mapping[str, ast.Module]) -> FlowReport:
    """Return every flow from a credential to a network request in the parsed files of a package."""
    analysis = _PackageAnalysis(ModuleIndex(trees))
    try:
        is_complete = analysis.run()
    except (RecursionError, _WorkLimitReached):
        # Only extreme code gets here. The caller reports it as a gap.
        is_complete = False
    flows = sorted(analysis.flows.values(), key=lambda flow: (flow.path, flow.line, len(flow.steps), flow.steps))
    return FlowReport(tuple(flows), is_complete)


class _WorkLimitReached(Exception):
    """Raised when a package needs too many steps."""


@dataclass
class _Values:
    """What is known about the variables of one scope at one point."""

    origins: dict[str, Origins] = field(default_factory=dict)
    # Variables that hold the location of a credential file, not its content.
    sensitive_paths: set[str] = field(default_factory=set)

    def copy(self) -> _Values:
        """Return an independent copy for one branch."""
        return _Values(dict(self.origins), set(self.sensitive_paths))

    @classmethod
    def merge(cls, branches: list[_Values]) -> _Values:
        """Join what is known after each branch.

        A harmless value that only some branches assign is left out. Otherwise
        ``send = None`` in one branch would hide an imported ``send``.
        """
        merged = cls()
        for name in dict.fromkeys(name for branch in branches for name in branch.origins):
            origins = union(*(branch.origins.get(name, ()) for branch in branches))
            if origins or all(name in branch.origins for branch in branches):
                merged.origins[name] = origins
        merged.sensitive_paths = set().union(*(branch.sensitive_paths for branch in branches))
        return merged


class _PackageAnalysis:
    """Summaries and flows of all files, refined round by round."""

    def __init__(self, index: ModuleIndex) -> None:
        """Start without any knowledge about the functions."""
        self.index = index
        self.flows: dict[tuple[str, int, FlowStep, FlowStep], PythonFlow] = {}
        self.module_values: dict[str, _Values] = {path: _Values() for path in index.modules}
        self._summaries: dict[ast.AST, HelperSummary] = {}
        self._work = 0
        # The top level of each file comes before its functions.
        self._units: list[tuple[PythonModule, FunctionNode | None]] = []
        for module in index.modules.values():
            self._units.append((module, None))
            self._units.extend((module, node) for node in ast.walk(module.tree) if isinstance(node, FunctionNode))

    def run(self) -> bool:
        """Repeat until nothing changes. Return False when the limit is reached first."""
        for number in range(MAX_FLOW_ROUNDS):
            before = (dict(self._summaries), dict(self.module_values), len(self.flows))
            for module, function in self._units if number % 2 == 0 else reversed(self._units):
                scope = _Scope(self, module, function)
                scope.run(module.tree.body if function is None else function.body)
                if function is None:
                    self.module_values[module.path] = scope.values
                else:
                    self._summaries[function] = self.summary(function).extend(scope.summary())
            if before == (self._summaries, self.module_values, len(self.flows)):
                return True
        return False

    def spend(self, amount: int) -> None:
        """Count work, and stop when a package needs far more than real code does."""
        self._work += amount
        if self._work > MAX_FLOW_WORK:
            raise _WorkLimitReached

    def summary(self, function: FunctionNode) -> HelperSummary:
        """Return what is known about a function so far."""
        return self._summaries.get(function, HelperSummary())

    def add_flow(self, flow: PythonFlow) -> None:
        """Store a flow once, with the first path that was found."""
        self.flows.setdefault((flow.path, flow.line, flow.steps[0], flow.steps[-1]), flow)


class _Scope:
    """Walk one function body, or the top level of a file, in source order."""

    def __init__(self, analysis: _PackageAnalysis, module: PythonModule, function: FunctionNode | None) -> None:
        """Bind the parameters of *function*, which is None for the top level."""
        self._analysis = analysis
        self._module = module
        # Imports inside a function are added to the first map.
        self._bindings: ChainMap[str, Binding] = ChainMap({}, module.bindings)
        self._aliases: ChainMap[str, str] = ChainMap({}, module.full_names)
        self._is_module = function is None
        self._returns: Origins = ()
        self._sinks: dict[tuple[str, FlowStep], ParameterSink] = {}
        self.values = _Values()
        if function is not None:
            for name in _parameters(function):
                self.values.origins[name] = (Origin((), parameter=name),)

    def summary(self) -> HelperSummary:
        """Return what callers have to know."""
        return HelperSummary(self._returns, tuple(self._sinks.values()))

    def run(self, body: Iterable[ast.stmt]) -> None:
        """Process statements in order."""
        for statement in body:
            self._statement(statement)

    def _statement(self, node: ast.stmt) -> None:
        """Process one statement."""
        self._analysis.spend(1)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if not self._is_module:
                for name, imported in import_bindings(node):
                    self._bindings[name] = imported
                    self._aliases[name] = full_name(name, imported)
        elif isinstance(node, ast.Assign):
            self._assign(node.targets, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if node.value is not None:
                self._assign([node.target], node.value, keep=isinstance(node, ast.AugAssign))
        elif isinstance(node, ast.Return):
            self._returns = union(self._returns, self._evaluate(node.value))
        elif isinstance(node, (ast.If, ast.While)):
            self._evaluate(node.test)
            self._branches(node.body, node.orelse)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._bind(node.target, self._evaluate(node.iter), is_path=False, keep=True)
            self._branches(node.body, node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                origins = self._evaluate(item.context_expr)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, origins, is_path=False)
            self.run(node.body)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            self._branches([*node.body, *node.orelse], *(handler.body for handler in node.handlers))
            self.run(node.finalbody)
        elif isinstance(node, ast.Match):
            self._evaluate(node.subject)
            self._branches(*(case.body for case in node.cases), [])
        else:
            for child in ast.iter_child_nodes(node):
                self._evaluate(child)

    def _branches(self, *bodies: Iterable[ast.stmt]) -> None:
        """Process alternatives from the same state, and keep what any of them leaves behind."""
        start = self.values
        results = []
        for body in bodies:
            self._analysis.spend(len(start.origins))
            self.values = start.copy()
            self.run(body)
            results.append(self.values)
        self.values = _Values.merge(results)

    def _assign(self, targets: Iterable[ast.expr], value: ast.expr, *, keep: bool = False) -> None:
        """Assign a value. *keep* adds to the old value instead of replacing it."""
        origins = self._evaluate(value)
        is_path = not origins and self._is_sensitive_path(value)
        for target in targets:
            self._bind(target, origins, is_path=is_path, keep=keep)

    def _bind(self, target: ast.expr, origins: Origins, *, is_path: bool, keep: bool = False) -> None:
        """Store the origins of a value in every variable of a target."""
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, origins, is_path=is_path, keep=keep)
            return
        if isinstance(target, ast.Starred):
            target = target.value
        name = _root_name(target)
        if name is None:
            return
        if keep or not isinstance(target, ast.Name):
            # Changing one item or attribute does not clean the rest of an object.
            origins = union(self._lookup(name), origins)
            is_path = is_path or name in self.values.sensitive_paths
        self.values.origins[name] = origins
        (self.values.sensitive_paths.add if is_path else self.values.sensitive_paths.discard)(name)

    def _evaluate(self, node: ast.AST | None) -> Origins:
        """Return the origins of an expression, and record every request inside it."""
        found: Origins = ()
        pending: list[ast.AST] = [node] if node is not None else []
        while pending:
            current = pending.pop()
            self._analysis.spend(1)
            if isinstance(current, ast.Name):
                found = union(found, self._name(current.id))
            elif isinstance(current, ast.Attribute):
                definition = self._definition(current)
                if definition is not None and definition.function is None:
                    found = union(found, self._module_value(definition))
                else:
                    pending.append(current.value)
            elif isinstance(current, ast.Call):
                found = union(found, self._call(current))
            elif isinstance(current, ast.NamedExpr):
                self._assign([current.target], current.value)
                pending.append(current.target)
            elif isinstance(current, ast.Compare):
                # The result of a comparison does not reveal the value.
                for child in ast.iter_child_nodes(current):
                    self._evaluate(child)
            elif isinstance(current, (ast.Yield, ast.YieldFrom)):
                self._returns = union(self._returns, self._evaluate(current.value))
            elif isinstance(current, ast.Subscript) and self._is_sensitive_environment(current):
                found = union(found, self._source(current))
            elif not isinstance(current, (ast.Constant, ast.expr_context, ast.operator)):
                pending.extend(reversed(list(ast.iter_child_nodes(current))))
        return found

    def _call(self, node: ast.Call) -> Origins:
        """Return the origins of a result, and record what the call sends."""
        arguments = {id(argument): self._evaluate(argument) for argument in node.args}
        arguments |= {id(keyword.value): self._evaluate(keyword.value) for keyword in node.keywords}
        definition = self._definition(node.func)
        if definition is not None and definition.function is not None:
            return self._helper_call(node, definition.name, definition.function, arguments)

        canonical = canonical_name(node.func, self._aliases)
        payloads, destination = network_payloads(node, canonical)
        for payload in payloads:
            self._send(node, arguments[id(payload)], (self._step(node, SENT_ACTION),), destination)
        if canonical.startswith(REQUEST_LIBRARIES) or canonical in NEUTRAL_CALLS:
            return ()
        if self._reads_credential(node, canonical):
            return self._source(node)
        origins = union(*arguments.values())
        if isinstance(node.func, ast.Attribute):
            name = _root_name(node.func)
            if origins and node.func.attr in MUTATING_METHODS and name in self.values.origins:
                self.values.origins[name] = union(self.values.origins[name], origins)
            origins = union(self._evaluate(node.func.value), origins)
        elif not isinstance(node.func, ast.Name):
            origins = union(self._evaluate(node.func), origins)
        return origins

    def _helper_call(
        self, node: ast.Call, name: str, function: FunctionNode, arguments: Mapping[int, Origins]
    ) -> Origins:
        """Apply the summary of a function that belongs to the package."""
        summary = self._analysis.summary(function)
        bound = _bind_arguments(node, function, arguments)
        for sink in summary.sinks:
            passed = self._step(node, PASSED_ACTION.format(name=name))
            self._send(node, bound.get(sink.parameter, ()), (passed, *sink.steps), sink.destination)
        returned = self._step(node, RETURNED_ACTION.format(name=name))
        return union(
            *(
                (origin.then(returned),) if origin.parameter is None else bound.get(origin.parameter, ())
                for origin in summary.returns
            )
        )

    def _send(self, node: ast.Call, origins: Origins, steps: tuple[FlowStep, ...], destination: str | None) -> None:
        """Record a flow for a credential, and a sink for a parameter."""
        for origin in origins:
            path = (*origin.steps, *steps)
            if origin.parameter is None:
                self._analysis.add_flow(PythonFlow(self._module.path, node.lineno, path, destination))
            else:
                self._sinks.setdefault((origin.parameter, path[-1]), ParameterSink(origin.parameter, path, destination))

    def _definition(self, node: ast.expr) -> Definition | None:
        """Return the package definition that an expression refers to."""
        names = _dotted_names(node)
        if not names or names[0] in self.values.origins:
            return None
        return self._analysis.index.resolve(self._module, self._bindings, names)

    def _name(self, name: str) -> Origins:
        """Return the origins of a variable, which can also be imported or global."""
        if name in self.values.origins:
            return self.values.origins[name]
        definition = self._analysis.index.resolve(self._module, self._bindings, (name,))
        if definition is not None:
            return self._module_value(definition) if definition.function is None else ()
        return self._lookup(name)

    def _lookup(self, name: str) -> Origins:
        """Return the origins of a local or global variable of this file."""
        if name in self.values.origins or self._is_module:
            return self.values.origins.get(name, ())
        return self._analysis.module_values[self._module.path].origins.get(name, ())

    def _module_value(self, definition: Definition) -> Origins:
        """Return the origins of a top-level variable of another file."""
        return self._analysis.module_values[definition.module.path].origins.get(definition.name, ())

    def _reads_credential(self, node: ast.Call, canonical: str) -> bool:
        """Return True for calls that read a credential variable or open a credential file."""
        if canonical in ENVIRONMENT_READ_CALLS:
            return _is_credential_name(literal_string(node.args[0]) if node.args else None)
        is_method = isinstance(node.func, ast.Attribute) and node.func.attr in FILE_READ_METHODS
        if canonical != "open" and not is_method:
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
            if isinstance(child, ast.Constant):
                # Quotes mark the ends of the text, as in the source.
                if isinstance(child.value, str) and SENSITIVE_PATH_RE.search(repr(child.value)):
                    return True
            elif isinstance(child, ast.Name) and self._is_path_variable(child.id):
                return True
            elif isinstance(child, ast.Attribute):
                definition = self._definition(child)
                if definition is not None and definition.function is None and self._is_imported_path(definition):
                    return True
        return False

    def _is_path_variable(self, name: str) -> bool:
        """Return True for a local, global or imported variable that names a credential file."""
        if name in self.values.origins:
            return name in self.values.sensitive_paths
        definition = self._analysis.index.resolve(self._module, self._bindings, (name,))
        if definition is not None:
            return definition.function is None and self._is_imported_path(definition)
        return name in self._analysis.module_values[self._module.path].sensitive_paths

    def _is_imported_path(self, definition: Definition) -> bool:
        """Return True when a variable of another file names a credential file."""
        return definition.name in self._analysis.module_values[definition.module.path].sensitive_paths

    def _is_sensitive_environment(self, node: ast.Subscript) -> bool:
        """Return True for ``os.environ["..."]`` with the name of a credential."""
        is_environment = canonical_name(node.value, self._aliases) == "os.environ"
        return is_environment and _is_credential_name(literal_string(node.slice))

    def _source(self, node: ast.expr) -> Origins:
        """Return the origin of a credential that is read here."""
        return (Origin((self._step(node, READS_ACTION),)),)

    def _step(self, node: ast.expr, action: str) -> FlowStep:
        """Return a step at the position of *node*."""
        return FlowStep(self._module.path, node.lineno, action)


def _parameters(function: FunctionNode) -> list[str]:
    """Return the names of all parameters."""
    arguments = function.args
    named = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    return [item.arg for item in (*named, arguments.vararg, arguments.kwarg) if item is not None]


def _bind_arguments(node: ast.Call, function: FunctionNode, arguments: Mapping[int, Origins]) -> dict[str, Origins]:
    """Return the origins that a call passes to each parameter."""
    positional = [item.arg for item in (*function.args.posonlyargs, *function.args.args)]
    named = {*positional, *(item.arg for item in function.args.kwonlyargs)}
    bound: dict[str, Origins] = {}

    def add(names: Iterable[str | None], origins: Origins) -> None:
        for name in names:
            if name is not None:
                bound[name] = union(bound.get(name, ()), origins)

    extra = function.args.vararg.arg if function.args.vararg else None
    options = function.args.kwarg.arg if function.args.kwarg else None
    for position, argument in enumerate(node.args):
        origins = arguments[id(argument)]
        if isinstance(argument, ast.Starred):
            # The number of values is unknown, so any later parameter can get one.
            add([*positional[position:], extra], origins)
            break
        add([positional[position] if position < len(positional) else extra], origins)
    for keyword in node.keywords:
        origins = arguments[id(keyword.value)]
        if keyword.arg is None:
            add([*sorted(named), options], origins)
        else:
            add([keyword.arg if keyword.arg in named else options], origins)
    return bound


def _dotted_names(node: ast.expr) -> tuple[str, ...]:
    """Return the parts of ``a.b.c``, or nothing for other expressions."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return (node.id, *reversed(names)) if isinstance(node, ast.Name) else ()


def _root_name(node: ast.expr) -> str | None:
    """Return the variable at the start of ``name.attribute[item]``."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_credential_name(name: str | None) -> bool:
    """Return True for names such as ``GITHUB_TOKEN``."""
    return name is not None and CREDENTIAL_ENV_KEY_RE.search(name) is not None
