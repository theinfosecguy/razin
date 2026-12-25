"""Collect the text of one skill package for the AI review."""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path, PurePosixPath
from re import Match

from razin.constants.ai_review import (
    AI_MAX_BUNDLE_CHARS,
    AI_MAX_FILE_CHARS,
    AI_MIN_PARTIAL_FILE_CHARS,
    AI_UNSHIPPED_DIRECTORIES,
    INVISIBLE_CHAR_FORMAT,
    INVISIBLE_OR_EMOJI_RE,
    OMITTED_BINARY,
    OMITTED_BUDGET,
    OMITTED_DIRECTORY,
    OMITTED_LIMIT,
    OMITTED_MEDIA,
    OMITTED_NESTED,
    OMITTED_SYMLINK,
    OMITTED_TRUNCATED,
    OMITTED_UNREADABLE,
    SECRET_REDACTION_FORMAT,
    SECRET_REDACTIONS,
)
from razin.constants.package_analysis import (
    ANALYZED_SCRIPT_SUFFIXES,
    MANIFEST_FILENAMES,
    UNSUPPORTED_SOURCE_SUFFIXES,
)
from razin.model.ai_review import BundledFile, OmittedMember, SkillBundle
from razin.scanner.package_files import bounded_package_paths, decode_text, matches_media_magic
from razin.types import PackageAnalysisConfig


def build_skill_bundle(
    skill_path: Path,
    *,
    limits: PackageAnalysisConfig,
    reviewed_directories: Collection[Path] = (),
    excluded_paths: tuple[Path, ...] = (),
) -> SkillBundle:
    """Read the package of *skill_path* and record everything that cannot be shown.

    *reviewed_directories* are the directories of all skills in this run, so
    that a nested skill counts as a gap only when nobody reviews it.
    """
    skill_path = skill_path.resolve()
    root = skill_path.parent
    paths, files_truncated, directories_truncated, ignored, gaps = bounded_package_paths(
        root, limits.max_files, limits.max_directories, excluded_paths
    )
    omitted = [_ignored_directory(root, relative, reviewed_directories) for relative in ignored]
    omitted.extend(OmittedMember(marker, OMITTED_UNREADABLE) for marker, _ in gaps)
    if files_truncated or directories_truncated:
        omitted.append(OmittedMember(".", OMITTED_LIMIT))
    if skill_path not in paths:
        paths = [skill_path, *paths]

    files: list[BundledFile] = []
    for path in paths:
        member = _read_member(path, path.relative_to(root).as_posix(), limits.max_file_mb * 1024 * 1024)
        if isinstance(member, BundledFile):
            files.append(member)
        else:
            omitted.append(member)
    files.sort(key=lambda item: (_priority(item, skill_path.name), item.path))
    shown, over_budget = _apply_budget(files)
    return SkillBundle(files=tuple(shown), omitted=tuple(sorted([*omitted, *over_budget], key=lambda item: item.path)))


def prepare_text(text: str) -> str:
    """Remove credentials and make invisible characters visible."""
    for name, pattern in SECRET_REDACTIONS:
        text = pattern.sub(SECRET_REDACTION_FORMAT.format(name=name), text)
    return INVISIBLE_OR_EMOJI_RE.sub(_show_invisible, text)


def _show_invisible(match: Match[str]) -> str:
    """Return an emoji unchanged and an invisible character as its code point."""
    return match["emoji"] or INVISIBLE_CHAR_FORMAT.format(code=ord(match["invisible"]))


def _ignored_directory(root: Path, relative: str, reviewed_directories: Collection[Path]) -> OmittedMember:
    """Describe a directory that was not entered."""
    if PurePosixPath(relative).name in AI_UNSHIPPED_DIRECTORIES:
        return OmittedMember(relative, OMITTED_DIRECTORY, is_gap=False)
    if root / relative in reviewed_directories:
        return OmittedMember(relative, OMITTED_NESTED, is_gap=False)
    return OmittedMember(relative, OMITTED_DIRECTORY)


def _read_member(path: Path, relative: str, max_bytes: int) -> BundledFile | OmittedMember:
    """Read one package member, or explain why it is not shown."""
    if path.is_symlink():
        return OmittedMember(relative, OMITTED_SYMLINK)
    try:
        if not path.is_file():
            return OmittedMember(relative, OMITTED_UNREADABLE)
        if path.stat().st_size > max_bytes:
            return OmittedMember(relative, OMITTED_BUDGET)
        data = path.read_bytes()
    except OSError:
        return OmittedMember(relative, OMITTED_UNREADABLE)
    text = decode_text(data)
    if text is not None:
        return BundledFile(relative, prepare_text(text))
    if matches_media_magic(path.suffix.lower(), data):
        return OmittedMember(relative, OMITTED_MEDIA, is_gap=False)
    return OmittedMember(relative, OMITTED_BINARY)


def _priority(file: BundledFile, skill_name: str) -> int:
    """Order files so that the most relevant ones survive the size budget."""
    path = PurePosixPath(file.path)
    if file.path == skill_name:
        return 0
    if path.suffix.lower() in ANALYZED_SCRIPT_SUFFIXES | UNSUPPORTED_SOURCE_SUFFIXES or file.text.startswith("#!"):
        return 1
    return 3 if path.name.lower() in MANIFEST_FILENAMES else 2


def _apply_budget(files: list[BundledFile]) -> tuple[list[BundledFile], list[OmittedMember]]:
    """Cut or drop files that exceed the size limits."""
    shown: list[BundledFile] = []
    omitted: list[OmittedMember] = []
    remaining = AI_MAX_BUNDLE_CHARS
    for file in files:
        allowed = min(remaining, AI_MAX_FILE_CHARS)
        if len(file.text) <= allowed:
            shown.append(file)
            remaining -= len(file.text)
        elif allowed >= AI_MIN_PARTIAL_FILE_CHARS:
            shown.append(BundledFile(file.path, file.text[:allowed]))
            omitted.append(OmittedMember(file.path, OMITTED_TRUNCATED))
            remaining -= allowed
        else:
            omitted.append(OmittedMember(file.path, OMITTED_BUDGET))
    return shown, omitted
