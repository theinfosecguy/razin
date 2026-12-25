"""Locations of the reports that a scan writes."""

from __future__ import annotations

from pathlib import Path

from razin.constants.ai_review import AI_REVIEW_FILENAME
from razin.constants.cache import CACHE_FILENAME
from razin.constants.reporting import (
    CSV_FINDINGS_FILENAME,
    FINDINGS_FILENAME,
    PURPOSE_ALIGNMENT_FILENAME,
    SARIF_FINDINGS_FILENAME,
    SUMMARY_FILENAME,
)


def generated_output_exclusions(out: Path | None, package_root: Path, skill_names: tuple[str, ...]) -> tuple[Path, ...]:
    """Return paths below *out* that Razin writes, so that no analysis reads its own reports."""
    if out is None:
        return ()
    try:
        out.relative_to(package_root)
    except ValueError:
        pass
    else:
        if out != package_root:
            return (out,)
    return generated_report_paths(out, skill_names)


def generated_report_paths(out: Path | None, skill_names: tuple[str, ...]) -> tuple[Path, ...]:
    """Return the exact files that a scan writes below *out*."""
    if out is None:
        return ()
    global_paths = (
        out / CACHE_FILENAME,
        out / CSV_FINDINGS_FILENAME,
        out / SARIF_FINDINGS_FILENAME,
    )
    skill_paths = tuple(
        path
        for skill_name in skill_names
        for path in (
            out / skill_name / AI_REVIEW_FILENAME,
            out / skill_name / FINDINGS_FILENAME,
            out / skill_name / SUMMARY_FILENAME,
            out / skill_name / PURPOSE_ALIGNMENT_FILENAME,
        )
    )
    return (*global_paths, *skill_paths)
