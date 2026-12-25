"""Collect the text of one skill package for the AI review."""

from __future__ import annotations

import codecs
from collections.abc import Collection
from pathlib import Path, PurePosixPath

from razin.ai_review.redaction import prepare_text
from razin.ai_review.report_artifacts import is_razin_report
from razin.constants.ai_review import (
    AI_MAX_BUNDLE_CHARS,
    AI_MAX_FILE_CHARS,
    AI_MAX_TOKEN_CHARS,
    AI_MIN_PARTIAL_FILE_CHARS,
    AI_UNSHIPPED_DIRECTORIES,
    OMITTED_BINARY,
    OMITTED_BUDGET,
    OMITTED_DIRECTORY,
    OMITTED_LIMIT,
    OMITTED_MEDIA,
    OMITTED_NESTED,
    OMITTED_REDACTED,
    OMITTED_REPORT,
    OMITTED_SYMLINK,
    OMITTED_TRUNCATED,
    OMITTED_UNREADABLE,
    TRAILING_WORD_RE,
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
    collector = _Collector(root, limits)
    for relative in ignored:
        collector.omit(relative, *_ignored_directory(root, relative, reviewed_directories))
    for marker, _ in gaps:
        collector.omit(marker, OMITTED_UNREADABLE)
    if files_truncated or directories_truncated:
        collector.omit(".", OMITTED_LIMIT)
    for path in sorted({skill_path, *paths}, key=lambda item: (_priority(item, skill_path), item.as_posix())):
        collector.collect(path)
    return collector.bundle()


class _Collector:
    """Read package members in order of relevance until the budget is used up."""

    def __init__(self, root: Path, limits: PackageAnalysisConfig) -> None:
        """Start with the full budget."""
        self._root = root
        self._max_file_bytes = limits.max_file_mb * 1024 * 1024
        self._remaining_bytes = limits.max_total_mb * 1024 * 1024
        self._remaining_chars = AI_MAX_BUNDLE_CHARS
        self._files: list[BundledFile] = []
        self._omitted: list[OmittedMember] = []
        self._shown_paths: set[str] = set()

    def bundle(self) -> SkillBundle:
        """Return everything collected so far."""
        return SkillBundle(files=tuple(self._files), omitted=tuple(sorted(self._omitted, key=lambda item: item.path)))

    def omit(self, relative: str, reason: str, is_gap: bool = True) -> None:
        """Record a member that is not shown, or not shown in full."""
        shown, _ = prepare_text(relative)
        self._omitted.append(OmittedMember(relative, reason, shown_path=shown, is_gap=is_gap))

    def collect(self, path: Path) -> None:
        """Show one member as far as the budget allows."""
        relative = path.relative_to(self._root).as_posix()
        try:
            if path.is_symlink():
                self.omit(relative, OMITTED_SYMLINK)
            elif not path.is_file():
                self.omit(relative, OMITTED_UNREADABLE)
            else:
                self._collect_file(path, relative, path.stat().st_size)
        except OSError:
            self.omit(relative, OMITTED_UNREADABLE)

    def _collect_file(self, path: Path, relative: str, size: int) -> None:
        """Read one regular file within the byte and character budgets."""
        allowed = min(self._remaining_chars, AI_MAX_FILE_CHARS)
        if size > min(self._max_file_bytes, self._remaining_bytes) or allowed < min(size, AI_MIN_PARTIAL_FILE_CHARS):
            self.omit(relative, OMITTED_BUDGET)
            return
        self._remaining_bytes -= size
        # UTF-8 needs at most four bytes per character, so more bytes could never be shown.
        with path.open("rb") as handle:
            data = handle.read(allowed * 4 + 1)
        is_cut = len(data) > allowed * 4
        text = _decode_prefix(data) if is_cut else decode_text(data)
        if text is None:
            is_media = matches_media_magic(path.suffix.lower(), data)
            self.omit(relative, OMITTED_MEDIA if is_media else OMITTED_BINARY, is_gap=not is_media)
        elif is_razin_report(text if not is_cut else path.read_text(encoding="utf-8", errors="replace")):
            self.omit(relative, OMITTED_REPORT)
        else:
            self._show(relative, text, allowed, is_cut=is_cut)

    def _show(self, relative: str, text: str, allowed: int, *, is_cut: bool) -> None:
        """Add the prepared text of one file."""
        if is_cut or len(text) > allowed:
            text, is_cut = _cut(text, allowed), True
        shown_text, text_redacted = prepare_text(text)
        shown_path, path_redacted = prepare_text(relative)
        if len(shown_text) > allowed:
            shown_text, is_cut = shown_text[:allowed], True
        if is_cut:
            self.omit(relative, OMITTED_TRUNCATED)
        if text_redacted or path_redacted:
            # The model cannot judge what it cannot see, so this must not count as a full review.
            self.omit(relative, OMITTED_REDACTED)
        self._files.append(BundledFile(relative, shown_text, shown_path=self._unique(shown_path)))
        self._remaining_chars -= len(shown_text)

    def _unique(self, shown_path: str) -> str:
        """Keep prompt paths distinct when redaction makes two names equal."""
        candidate, number = shown_path, 1
        while candidate in self._shown_paths:
            number += 1
            candidate = f"{shown_path}#{number}"
        self._shown_paths.add(candidate)
        return candidate


def _ignored_directory(root: Path, relative: str, reviewed_directories: Collection[Path]) -> tuple[str, bool]:
    """Return why a directory was not entered, and whether that is a gap."""
    if PurePosixPath(relative).name in AI_UNSHIPPED_DIRECTORIES:
        return OMITTED_DIRECTORY, False
    if root / relative in reviewed_directories:
        return OMITTED_NESTED, False
    return OMITTED_DIRECTORY, True


def _priority(path: Path, skill_path: Path) -> int:
    """Order files, without reading them, so that the most relevant ones get the budget."""
    if path == skill_path:
        return 0
    suffix = path.suffix.lower()
    if suffix == "" or suffix in ANALYZED_SCRIPT_SUFFIXES | UNSUPPORTED_SOURCE_SUFFIXES:
        return 1
    return 3 if path.name.lower() in MANIFEST_FILENAMES else 2


def _decode_prefix(data: bytes) -> str | None:
    """Decode the start of a longer file, which may end inside a character."""
    if b"\x00" in data:
        return None
    try:
        return codecs.getincrementaldecoder("utf-8")().decode(data, final=False)
    except UnicodeDecodeError:
        return None


def _cut(text: str, length: int) -> str:
    """Cut *text* without leaving the recognizable start of a credential at its end."""
    head = text[:length]
    last_word = TRAILING_WORD_RE.search(head, max(0, length - AI_MAX_TOKEN_CHARS))
    return head[: last_word.start()] if last_word is not None else head
