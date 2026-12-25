"""Bounded, read-only access to the files of one skill package."""

from __future__ import annotations

import os
from pathlib import Path

from razin.constants.package_analysis import (
    IGNORED_PACKAGE_DIRECTORIES,
    MEDIA_CONTAINER_TYPES,
    MEDIA_MAGIC_PREFIXES,
    UNSUPPORTED_BINARY_MAGIC_PREFIXES,
)
from razin.utils import is_skill_markdown_name


def bounded_package_paths(
    root: Path,
    max_files: int,
    max_directories: int,
    excluded_paths: tuple[Path, ...],
) -> tuple[list[Path], bool, bool, tuple[str, ...], tuple[tuple[str, str], ...]]:
    """List package members in a stable order without following links or entering nested skills.

    Return the paths, whether the file and directory limits were hit, the
    directories that were not entered, and traversal gaps with their reasons.
    """
    paths: list[Path] = []
    truncated = False
    directory_count = 0
    ignored_directories: set[str] = set()
    traversal_gaps: dict[str, str] = {}
    excluded = tuple(
        path.resolve() for path in excluded_paths if path.resolve() != root.resolve() and is_within(path, root)
    )

    def onerror(error: OSError) -> None:
        try:
            relative = Path(error.filename).relative_to(root).as_posix() if error.filename else "."
        except ValueError:
            relative = "."
        traversal_gaps[f"directory-read-error:{relative}"] = "Package directory could not be traversed."

    for current, dirnames, filenames in os.walk(root, topdown=True, onerror=onerror, followlinks=False):
        current_path = Path(current)
        if any(is_within(current_path, excluded_path) for excluded_path in excluded):
            dirnames[:] = []
            continue
        directory_count += 1
        if directory_count > max_directories:
            return paths, truncated, True, tuple(sorted(ignored_directories)), tuple(sorted(traversal_gaps.items()))
        symlinked_dirs = sorted(name for name in dirnames if (current_path / name).is_symlink())
        paths.extend(current_path / name for name in symlinked_dirs)
        if len(paths) > max_files:
            return (
                paths[:max_files],
                True,
                False,
                tuple(sorted(ignored_directories)),
                tuple(sorted(traversal_gaps.items())),
            )
        ignored_directories.update(
            (current_path / name).relative_to(root).as_posix()
            for name in dirnames
            if name in IGNORED_PACKAGE_DIRECTORIES
        )
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in IGNORED_PACKAGE_DIRECTORIES
            and name not in symlinked_dirs
            and not any(is_within(current_path / name, excluded_path) for excluded_path in excluded)
        )
        filenames.sort()
        if current_path != root and any(is_skill_markdown_name(name) for name in filenames):
            if "__pycache__" in current_path.relative_to(root).parts:
                relative = current_path.relative_to(root).as_posix()
                traversal_gaps[f"nested-skill-cache:{relative}"] = (
                    "Nested skill in a Python cache directory was not analyzed as part of this package."
                )
            ignored_directories.add(current_path.relative_to(root).as_posix())
            dirnames[:] = []
            continue
        for filename in filenames:
            file_path = current_path / filename
            if any(is_within(file_path, excluded_path) for excluded_path in excluded):
                continue
            paths.append(file_path)
            if len(paths) > max_files:
                truncated = True
                return (
                    paths[:max_files],
                    truncated,
                    False,
                    tuple(sorted(ignored_directories)),
                    tuple(sorted(traversal_gaps.items())),
                )
    return paths, truncated, False, tuple(sorted(ignored_directories)), tuple(sorted(traversal_gaps.items()))


def is_within(path: Path, parent: Path) -> bool:
    """Return True when *path* resolves to a location at or below *parent*."""
    try:
        path.resolve().relative_to(parent)
    except ValueError:
        return False
    return True


def decode_text(data: bytes) -> str | None:
    """Return UTF-8 text, or None for binary content."""
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def matches_media_magic(suffix: str, data: bytes) -> bool:
    """Return True when *data* starts like the media type that *suffix* names."""
    if data.startswith(UNSUPPORTED_BINARY_MAGIC_PREFIXES):
        return False
    if suffix == ".webp":
        return data.startswith(b"RIFF") and data[8:12] == b"WEBP"
    if suffix in MEDIA_CONTAINER_TYPES:
        return data[4:8] in MEDIA_CONTAINER_TYPES[suffix]
    return data.startswith(MEDIA_MAGIC_PREFIXES.get(suffix, ()))
