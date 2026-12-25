"""Find out which names belong to a function, by the scope rules of Python."""

from __future__ import annotations

import ast
from collections import deque
from collections.abc import Iterator

from .model import FunctionNode


def functions_with_parents(tree: ast.Module) -> Iterator[tuple[FunctionNode, FunctionNode | None]]:
    """Return every function with the function around it, outer functions first.

    Classes are skipped, because methods do not see the names of their class.
    """
    pending: deque[tuple[ast.AST, FunctionNode | None]] = deque([(tree, None)])
    while pending:
        node, parent = pending.popleft()
        if isinstance(node, FunctionNode):
            yield node, parent
            parent = node
        pending.extend((child, parent) for child in ast.iter_child_nodes(node))


def parameters(function: FunctionNode | ast.Lambda) -> list[str]:
    """Return the names of all parameters."""
    arguments = function.args
    named = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    return [item.arg for item in (*named, arguments.vararg, arguments.kwarg) if item is not None]


def pattern_names(pattern: ast.pattern) -> list[str]:
    """Return the names that a ``case`` pattern binds."""
    found = []
    for node in ast.walk(pattern):
        name = node.rest if isinstance(node, ast.MatchMapping) else getattr(node, "name", None)
        if isinstance(name, str):
            found.append(name)
    return found


def imported_as(alias: ast.alias) -> str:
    """Return the name that an import binds."""
    return alias.asname or alias.name.partition(".")[0]


def scope_names(function: FunctionNode) -> tuple[frozenset[str], frozenset[str]]:
    """Return the names that a function binds itself, and those that it declares as ``global``."""
    bound = set(parameters(function))
    global_names: set[str] = set()
    nonlocal_names: set[str] = set()
    pending: list[ast.AST] = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.comprehension):
            # Its variable exists only inside the comprehension.
            pending.extend((node.iter, *node.ifs))
            continue
        if isinstance(node, ast.Global):
            global_names.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocal_names.update(node.names)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bound.update(imported_as(alias) for alias in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name is not None:
            bound.add(node.name)
        elif isinstance(node, ast.match_case):
            bound.update(pattern_names(node.pattern))
        pending.extend(ast.iter_child_nodes(node))
    return frozenset(bound - global_names - nonlocal_names), frozenset(global_names)
