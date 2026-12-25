"""Find the package file behind an import, without importing anything."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath


class ModuleIndex:
    """Map module locations to the files of one package.

    A location is the path of a module without its suffix, such as
    ``scripts/net`` for both ``scripts/net.py`` and ``scripts/net/__init__.py``.
    """

    def __init__(self, trees: Mapping[str, ast.Module]) -> None:
        """Index the parsed files by their path in the package."""
        self.trees = dict(sorted(trees.items()))
        self._files: dict[str, str] = {}
        self._directories: set[str] = set()
        self._exported = {path: _literal_all(tree) for path, tree in self.trees.items()}
        for path in self.trees:
            file = PurePosixPath(path)
            is_package = file.name == "__init__.py"
            location = (file.parent if is_package else file.with_suffix("")).as_posix()
            if is_package or location not in self._files:
                # Python prefers a package over a module with the same name.
                self._files[location] = path
            self._directories.update(parent.as_posix() for parent in file.parents)

    def file(self, location: str) -> str | None:
        """Return the file of a module, or None for a directory without ``__init__.py``."""
        return self._files.get(location)

    def exists(self, location: str) -> bool:
        """Return True for a module or a directory of the package."""
        return location in self._files or location in self._directories

    def star_import_names(self, path: str, names: Iterable[str]) -> list[str]:
        """Return the names that ``import *`` takes from a file that binds *names*."""
        exported = self._exported[path]
        return exported if exported is not None else [name for name in names if not name.startswith("_")]

    def locate(self, importer: str, dotted: str, level: int = 0) -> str | None:
        """Return the location of an imported module, or None when it is not part of the package.

        Python searches the directory of the started script first. That can be
        any directory above the importing file, so the closest one is used.
        """
        directory = PurePosixPath(importer).parent
        directories = [directory, *directory.parents]
        if level > len(directories):
            return None
        bases = directories[level - 1 : level] if level else directories
        locations = [base.joinpath(*dotted.split(".")).as_posix() if dotted else base.as_posix() for base in bases]
        for location in locations:
            if location in self._files:
                return location
        return next((location for location in locations if location in self._directories), None)


def submodule(location: str, name: str) -> str:
    """Return the location of a module inside a package."""
    return (PurePosixPath(location) / name).as_posix()


def _literal_all(tree: ast.Module) -> list[str] | None:
    """Return ``__all__`` when it is one plain list, and None when it is missing or computed."""
    uses = [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == "__all__"]
    if len(uses) != 1:
        return None
    for statement in tree.body:
        if (
            isinstance(statement, ast.Assign)
            and statement.targets == uses
            and isinstance(statement.value, (ast.List, ast.Tuple))
        ):
            names = [item.value for item in statement.value.elts if isinstance(item, ast.Constant)]
            exported = [name for name in names if isinstance(name, str)]
            return exported if len(exported) == len(statement.value.elts) else None
    return None
