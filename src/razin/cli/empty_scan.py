"""User-facing message for scans that found no skill."""

from __future__ import annotations

from pathlib import Path

from razin.constants.reporting import (
    EMPTY_SCAN_COVERAGE_HINT,
    EMPTY_SCAN_FAILURE_HINT,
    EMPTY_SCAN_FAILURE_LABEL,
    EMPTY_SCAN_MESSAGE,
    EMPTY_SCAN_NON_BLOCKING_HINT,
    EMPTY_SCAN_WARNING_LABEL,
)


def empty_scan_message(
    *,
    root: Path,
    skill_globs: tuple[str, ...],
    exit_code: int,
    require_complete_coverage: bool,
) -> str:
    """Explain what was searched and how to resolve an empty scan."""
    return EMPTY_SCAN_MESSAGE.format(
        label=EMPTY_SCAN_FAILURE_LABEL if exit_code else EMPTY_SCAN_WARNING_LABEL,
        root=root.resolve(),
        globs=", ".join(skill_globs),
        hint=_hint(exit_code=exit_code, require_complete_coverage=require_complete_coverage),
    )


def _hint(*, exit_code: int, require_complete_coverage: bool) -> str:
    """Return the next step that applies to this outcome."""
    if exit_code == 0:
        return EMPTY_SCAN_NON_BLOCKING_HINT
    if require_complete_coverage:
        return EMPTY_SCAN_COVERAGE_HINT
    return EMPTY_SCAN_FAILURE_HINT
