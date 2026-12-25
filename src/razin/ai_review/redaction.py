"""Prepare skill text and file names for a provider."""

from __future__ import annotations

from re import Match

from razin.constants.ai_review import (
    INVISIBLE_CHAR_FORMAT,
    INVISIBLE_OR_EMOJI_RE,
    SECRET_REDACTION_FORMAT,
    SECRET_REDACTIONS,
)


def prepare_text(text: str, limit: int | None = None) -> tuple[str, bool]:
    """Remove credentials and make invisible characters visible.

    Return the text and whether anything was removed. Line breaks are kept,
    so line numbers in the result match the original.

    Only the first *limit* characters of *text* are used. The rest helps to
    recognize a credential that crosses the limit, which is removed as a whole.
    """
    end = len(text) if limit is None else min(limit, len(text))
    parts: list[str] = []
    position = 0
    is_redacted = False
    for start, stop, name in _find_credentials(text):
        if start >= end:
            break
        if start < position:
            # Overlaps a longer or more specific match, whose placeholder is already there.
            parts.append(_line_breaks(text[position:stop]))
        else:
            parts.append(_show_invisible(text[position:start]))
            parts.append(SECRET_REDACTION_FORMAT.format(name=name) + _line_breaks(text[start:stop]))
        position = max(position, stop)
        is_redacted = True
    parts.append(_show_invisible(text[position:end]))
    return "".join(parts), is_redacted


def _find_credentials(text: str) -> list[tuple[int, int, str]]:
    """Return start, end and name of every credential, the most specific name first."""
    matches = [
        (match.start(), rank, match.end(), name)
        for rank, (name, pattern) in enumerate(SECRET_REDACTIONS)
        for match in pattern.finditer(text)
    ]
    return [(start, stop, name) for start, _, stop, name in sorted(matches)]


def _line_breaks(removed: str) -> str:
    """Return the line breaks inside removed text."""
    return "\n" * (len(removed.splitlines()) - 1)


def _show_invisible(text: str) -> str:
    """Write invisible characters as code points, and keep emoji."""
    return INVISIBLE_OR_EMOJI_RE.sub(_replace_invisible, text)


def _replace_invisible(match: Match[str]) -> str:
    """Return an emoji unchanged and an invisible character as its code point."""
    return match["emoji"] or INVISIBLE_CHAR_FORMAT.format(code=ord(match["invisible"]))
