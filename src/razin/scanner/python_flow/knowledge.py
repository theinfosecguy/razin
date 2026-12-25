"""What is known about a package while its files are analyzed in rounds."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator

from razin.constants.python_flow import MAX_FLOW_WORK

from .model import FlowStep, FunctionNode, HelperSummary, Names, Origin, Origins, ParameterSink, PythonFlow, Value
from .modules import ModuleIndex, submodule
from .scopes import scope_names

FlowKey = tuple[str, int, FlowStep, FlowStep]


class WorkLimitReached(Exception):
    """Raised when a package needs too many steps."""


class Knowledge:
    """Names, helper summaries and flows found so far, and the work that was needed."""

    def __init__(self, index: ModuleIndex) -> None:
        """Start without any knowledge."""
        self.index = index
        # The names of every file and function after its last line.
        self.module_names: dict[str, Names] = {path: {} for path in index.trees}
        self.function_names: dict[FunctionNode, Names] = {}
        self.summaries: dict[FunctionNode, HelperSummary] = {}
        self.flows: dict[FlowKey, PythonFlow] = {}
        self._scope_names: dict[FunctionNode, tuple[frozenset[str], frozenset[str]]] = {}
        self._work = 0

    def snapshot(self) -> tuple[object, ...]:
        """Return a copy to find out whether a round changed anything."""
        return dict(self.module_names), dict(self.function_names), dict(self.summaries), len(self.flows)

    def spend(self, amount: int) -> None:
        """Count work, and stop when a package needs far more than real code does."""
        self._work += amount
        if self._work > MAX_FLOW_WORK:
            raise WorkLimitReached

    def scope_names(self, function: FunctionNode | None) -> tuple[frozenset[str], frozenset[str]]:
        """Return the names that a function binds itself, and those that it declares as ``global``."""
        if function is None:
            return frozenset(), frozenset()
        if function not in self._scope_names:
            self._scope_names[function] = scope_names(function)
        return self._scope_names[function]

    def add_flow(self, flow: PythonFlow) -> None:
        """Store a flow once, with the first path that was found."""
        self.flows.setdefault((flow.path, flow.line, flow.steps[0], flow.steps[-1]), flow)

    def add_summary(self, function: FunctionNode, new: HelperSummary) -> None:
        """Add knowledge about a function. Known paths stay, so functions that call each other settle."""
        old = self.summaries.get(function, HelperSummary())
        self.spend(len(old.sinks) + len(new.sinks))
        sinks: dict[tuple[str, FlowStep], ParameterSink] = {}
        for sink in (*old.sinks, *new.sinks):
            sinks.setdefault((sink.parameter, sink.steps[-1]), sink)
        self.summaries[function] = HelperSummary(self.union(old.returns, new.returns), tuple(sinks.values()))

    def union(self, *groups: Origins) -> Origins:
        """Join origins, keeping the first path to each."""
        filled = [group for group in groups if group]
        if len(filled) < 2:
            return filled[0] if filled else ()
        self.spend(sum(map(len, filled)))
        joined: dict[object, Origin] = {}
        for group in filled:
            for origin in group:
                joined.setdefault(origin.key, origin)
        return tuple(joined.values())

    def join(self, values: Iterable[Value]) -> Value:
        """Return everything that one of several values can stand for."""
        distinct = list(dict.fromkeys(values))
        if len(distinct) == 1:
            return distinct[0]
        functions = dict.fromkeys(item for value in distinct for item in value.functions)
        modules = dict.fromkeys(item for value in distinct for item in value.modules)
        library_names = dict.fromkeys(item for value in distinct for item in value.library_names)
        self.spend(len(functions) + len(modules) + len(library_names))
        return Value(
            origins=self.union(*(value.origins for value in distinct)),
            is_sensitive_path=any(value.is_sensitive_path for value in distinct),
            functions=tuple(functions),
            modules=tuple(modules),
            library_names=tuple(library_names),
        )

    def imported(self, importer: str, node: ast.Import | ast.ImportFrom) -> Iterator[tuple[str, Value]]:
        """Return the names that an import binds, with everything known about them."""
        for alias in node.names:
            if isinstance(node, ast.Import):
                yield self._imported_module(importer, alias)
                continue
            location = self.index.locate(importer, node.module or "", node.level)
            if alias.name == "*":
                yield from self._star_import(location)
                continue
            value = self._module_member(location, alias.name) if location is not None else None
            if value is None:
                value = Value(library_names=() if node.level else (f"{node.module}.{alias.name}",))
            yield alias.asname or alias.name, value

    def member(self, value: Value, name: str) -> Value:
        """Return what ``value.name`` stands for."""
        members = [self._module_member(location, name) for location in value.modules]
        known = [member for member in members if member is not None]
        if known:
            return self.join(known)
        # An attribute of an object with a credential can hold that credential.
        return Value(origins=value.origins, library_names=tuple(f"{item}.{name}" for item in value.library_names))

    def _imported_module(self, importer: str, alias: ast.alias) -> tuple[str, Value]:
        """Return the binding of ``import a.b`` or ``import a.b as c``."""
        root, *inner = alias.name.split(".")
        location = self.index.locate(importer, alias.name)
        if alias.asname is not None:
            return alias.asname, Value(modules=(location,) if location else (), library_names=(alias.name,))
        # ``import a.b`` binds only ``a``.
        for _ in inner:
            location = location.rpartition("/")[0] or "." if location else None
        return root, Value(modules=(location,) if location else (), library_names=(root,))

    def _star_import(self, location: str | None) -> Iterator[tuple[str, Value]]:
        """Return the names that ``import *`` takes from a module of the package."""
        path = self.index.file(location) if location is not None else None
        if location is None or path is None:
            return
        for name in self.index.star_import_names(path, self.module_names[path]):
            self.spend(1)
            value = self._module_member(location, name)
            if value is not None:
                yield name, value

    def _module_member(self, location: str, name: str) -> Value | None:
        """Return a name of a module, or one of its submodules."""
        path = self.index.file(location)
        if path is not None and name in self.module_names[path]:
            return self.module_names[path][name]
        inner = submodule(location, name)
        return Value(modules=(inner,)) if self.index.exists(inner) else None
