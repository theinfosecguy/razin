"""Prepare skill text and file names for a provider."""

from __future__ import annotations

from functools import partial
from re import Match

from razin.constants.ai_review import (
    INVISIBLE_CHAR_FORMAT,
    INVISIBLE_OR_EMOJI_RE,
    SECRET_REDACTION_FORMAT,
    SECRET_REDACTIONS,
)


def prepare_text(text: str) -> tuple[str, bool]:
    """Remove credentials and make invisible characters visible.

    Return the text and whether anything was removed. Line breaks are kept,
    so line numbers in the result match the original.
    """
    removed = 0
    for name, pattern in SECRET_REDACTIONS:
        text, count = pattern.subn(partial(_redact, SECRET_REDACTION_FORMAT.format(name=name)), text)
        removed += count
    return INVISIBLE_OR_EMOJI_RE.sub(_show_invisible, text), removed > 0


def _redact(placeholder: str, match: Match[str]) -> str:
    """Return the placeholder with the line breaks of the removed text."""
    return placeholder + "\n" * (len(match[0].splitlines()) - 1)


def _show_invisible(match: Match[str]) -> str:
    """Return an emoji unchanged and an invisible character as its code point."""
    return match["emoji"] or INVISIBLE_CHAR_FORMAT.format(code=ord(match["invisible"]))
