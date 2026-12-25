"""Follow credentials through assignments, helper functions and local imports.

Files are only parsed, never imported or run. The first rounds settle what the
imported names stand for. The next ones summarize each function as the
credentials it returns and the parameters it sends, until nothing changes. Every
second round runs backwards, so that long chains settle quickly in either
direction.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping, Sequence

from razin.constants.python_flow import MAX_FLOW_ROUNDS

from .knowledge import Knowledge, WorkLimitReached
from .model import FlowReport, FunctionNode
from .modules import ModuleIndex
from .scopes import functions_with_parents
from .walker import ScopeWalker

Unit = Callable[[], None]


def find_python_flows(trees: Mapping[str, ast.Module]) -> FlowReport:
    """Return every flow from a credential to a network request in the parsed files of a package."""
    knowledge = Knowledge(ModuleIndex(trees))
    try:
        is_complete = _analyze(knowledge)
    except (RecursionError, WorkLimitReached):
        # Only extreme code gets here. The caller reports it as a gap.
        is_complete = False
    flows = sorted(knowledge.flows.values(), key=lambda flow: (flow.path, flow.line, len(flow.steps), flow.steps))
    return FlowReport(tuple(flows), is_complete)


def _analyze(knowledge: Knowledge) -> bool:
    """Analyze all files. Return False when a limit is reached first."""
    files: list[Unit] = []
    units: list[Unit] = []
    for path, tree in knowledge.index.trees.items():
        top_level = _top_level_unit(knowledge, path, tree)
        files.append(top_level)
        units.append(top_level)
        parents: dict[FunctionNode, tuple[FunctionNode, ...]] = {}
        for function, parent in functions_with_parents(tree):
            parents[function] = (parent, *parents[parent]) if parent is not None else ()
            units.append(_function_unit(knowledge, path, function, parents[function]))

    names_settled = _repeat(knowledge, files)
    # An unsettled name can point to the wrong function, so these flows are not reliable.
    knowledge.flows.clear()
    return _repeat(knowledge, units) and names_settled


def _repeat(knowledge: Knowledge, units: Sequence[Unit]) -> bool:
    """Run all units until nothing changes. Return False when the limit is reached first."""
    for number in range(MAX_FLOW_ROUNDS):
        before = knowledge.snapshot()
        for unit in units if number % 2 == 0 else reversed(units):
            unit()
        if before == knowledge.snapshot():
            return True
    return False


def _top_level_unit(knowledge: Knowledge, path: str, tree: ast.Module) -> Unit:
    """Return the analysis of the top level of a file."""

    def run() -> None:
        walker = ScopeWalker(knowledge, path)
        walker.run(tree.body)
        knowledge.module_names[path] = walker.names

    return run


def _function_unit(
    knowledge: Knowledge, path: str, function: FunctionNode, enclosing: tuple[FunctionNode, ...]
) -> Unit:
    """Return the analysis of a function inside the *enclosing* ones, innermost first."""

    def run() -> None:
        walker = ScopeWalker(knowledge, path, function, enclosing)
        walker.run(function.body)
        knowledge.function_names[function] = walker.names
        knowledge.add_summary(function, walker.summary())

    return run
