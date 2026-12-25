"""Find the package file and the definition behind a name, without importing anything."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath

from razin.constants.python_flow import MAX_REEXPORT_DEPTH

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class ImportedName:
    """Name bound by an import. *symbol* is None when the name is a module."""

    module: str
    level: int
    symbol: str | None = None


Binding = FunctionNode | ImportedName


@dataclass(frozen=True)
class PythonModule:
    """Parsed file with the names that its top level binds."""

    path: str
    tree: ast.Module
    bindings: dict[str, Binding]
    full_names: dict[str, str]
    star_imports: tuple[ImportedName, ...]


@dataclass(frozen=True)
class Definition:
    """Top-level function or variable of a package file. *function* is None for a variable."""

    module: PythonModule
    name: str
    function: FunctionNode | None


class ModuleIndex:
    """Resolve imports between the files of one package."""

    def __init__(self, trees: Mapping[str, ast.Module]) -> None:
        """Index the parsed files by their path in the package."""
        self.modules = {path: _build_module(path, tree) for path, tree in sorted(trees.items())}

    def resolve(
        self, module: PythonModule, bindings: Mapping[str, Binding], names: tuple[str, ...]
    ) -> Definition | None:
        """Return the definition of a dotted name such as ``helpers.net.send``."""
        return self._resolve(module, bindings, names, MAX_REEXPORT_DEPTH)

    def _resolve(
        self, module: PythonModule, bindings: Mapping[str, Binding], names: tuple[str, ...], depth: int
    ) -> Definition | None:
        """Resolve a name and follow re-exports up to *depth* files."""
        if depth == 0:
            return None
        binding = bindings.get(names[0])
        if isinstance(binding, FunctionNode):
            return Definition(module, names[0], binding) if len(names) == 1 else None
        if isinstance(binding, ImportedName):
            symbols = names[1:] if binding.symbol is None else (binding.symbol, *names[1:])
            return self._in_module(module, binding, symbols, depth)
        for star_import in module.star_imports:
            found = self._in_module(module, star_import, names, depth)
            if found is not None and (found.function is not None or _assigns(found.module.tree, found.name)):
                return found
        return None

    def _in_module(
        self, importer: PythonModule, target: ImportedName, symbols: tuple[str, ...], depth: int
    ) -> Definition | None:
        """Look *symbols* up in an imported module or in one of its submodules."""
        for split in range(len(symbols) - 1, -1, -1):
            dotted = ".".join(part for part in (target.module, *symbols[:split]) if part)
            found = self._find_file(importer.path, dotted, target.level)
            if found is None:
                continue
            rest = symbols[split:]
            if rest[0] in found.bindings or found.star_imports:
                definition = self._resolve(found, found.bindings, rest, depth - 1)
                if definition is not None:
                    return definition
            return Definition(found, rest[0], None) if len(rest) == 1 else None
        return None

    def _find_file(self, importer: str, dotted: str, level: int) -> PythonModule | None:
        """Return the package file of a module.

        Python searches the directory of the started script first. That can be
        any directory above the importing file, so the closest one is used.
        """
        directory = PurePosixPath(importer).parent
        if level > 1:
            parents = [directory, *directory.parents]
            if level > len(parents):
                return None
            directory = parents[level - 1]
        bases = (directory,) if level else (directory, *directory.parents)
        for base in bases:
            location = base.joinpath(*dotted.split(".")) if dotted else base
            for candidate in (location.parent / f"{location.name}.py", location / "__init__.py"):
                if candidate.as_posix() in self.modules:
                    return self.modules[candidate.as_posix()]
        return None


def import_bindings(node: ast.Import | ast.ImportFrom) -> Iterator[tuple[str, ImportedName]]:
    """Return the names that an import statement binds, with ``*`` for a star import."""
    for alias in node.names:
        if isinstance(node, ast.ImportFrom):
            yield alias.asname or alias.name, ImportedName(node.module or "", node.level, alias.name)
        elif alias.asname is not None:
            yield alias.asname, ImportedName(alias.name, 0)
        else:
            root = alias.name.partition(".")[0]
            yield root, ImportedName(root, 0)


def full_name(name: str, binding: Binding) -> str:
    """Return the dotted name behind a binding, for comparison with library functions."""
    if not isinstance(binding, ImportedName) or binding.level:
        return name
    return f"{binding.module}.{binding.symbol}" if binding.symbol is not None else binding.module


def module_statements(body: Iterable[ast.stmt]) -> Iterator[ast.stmt]:
    """Return the statements that run in the same scope, including those in blocks such as ``if`` and ``try``."""
    pending = list(body)[::-1]
    while pending:
        statement = pending.pop()
        yield statement
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        blocks: list[ast.stmt] = []
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.stmt):
                blocks.append(child)
            elif isinstance(child, (ast.ExceptHandler, ast.match_case)):
                blocks.extend(child.body)
        pending.extend(blocks[::-1])


def _build_module(path: str, tree: ast.Module) -> PythonModule:
    """Collect the top-level names of a file. The last binding of a name wins, as at runtime."""
    bindings: dict[str, Binding] = {}
    star_imports: list[ImportedName] = []
    for statement in module_statements(tree.body):
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bindings[statement.name] = statement
        elif isinstance(statement, (ast.Import, ast.ImportFrom)):
            for name, imported in import_bindings(statement):
                if name == "*":
                    star_imports.append(ImportedName(imported.module, imported.level))
                else:
                    bindings[name] = imported
    full_names = {name: full_name(name, binding) for name, binding in bindings.items()}
    return PythonModule(path, tree, bindings, full_names, tuple(star_imports))


def _assigns(tree: ast.Module, name: str) -> bool:
    """Return True when the top level of a file assigns *name*."""
    return any(
        isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == name
        for statement in module_statements(tree.body)
        if isinstance(statement, (ast.Assign, ast.AnnAssign))
        for node in ast.walk(statement)
    )
