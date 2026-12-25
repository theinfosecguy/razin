"""Validate model answers and check their evidence against the reviewed files."""

from __future__ import annotations

import json
from bisect import bisect_right
from functools import cached_property
from pathlib import PurePosixPath
from typing import cast

from razin.constants.ai_review import (
    AI_CATEGORY_REVIEWER_MANIPULATION,
    AI_CONCERN_CATEGORIES,
    AI_CONCERN_SEVERITIES,
    AI_MAX_CHECKED_CONCERNS,
    AI_MAX_CONCERNS,
    AI_MAX_QUOTE_LENGTH,
    AI_MAX_TEXT_LENGTH,
    AI_MIN_QUOTE_LENGTH,
    AI_VERDICT_RANK,
)
from razin.exceptions import AiResponseError
from razin.model.ai_review import AiAssessment, AiConcern, BundledFile, SkillBundle
from razin.types import Severity
from razin.types.ai_review import AiVerdict


def parse_assessment(text: str, bundle: SkillBundle) -> AiAssessment:
    """Return the validated review in *text*.

    Concerns without a matching quote are discarded. The verdict is raised to
    ``suspicious`` when a verified concern contradicts a benign verdict, and
    an accusation without any verified concern is rejected.
    """
    payload = _load_object(text)
    verdict = payload.get("verdict")
    raw_concerns = payload.get("concerns")
    if not isinstance(verdict, str) or verdict not in AI_VERDICT_RANK:
        raise AiResponseError("answer has no valid verdict")
    if not isinstance(raw_concerns, list):
        raise AiResponseError("answer has no list of concerns")

    sources = {file.shown_path: _Source(file) for file in bundle.files}
    # Severe concerns go first, so that neither limit drops them in favor of minor ones.
    checked = sorted(raw_concerns, key=_severity_rank, reverse=True)[:AI_MAX_CHECKED_CONCERNS]
    verified = [concern for raw in checked if (concern := _verify_concern(raw, sources)) is not None]
    if verdict != "benign" and not verified:
        raise AiResponseError(f"{verdict} verdict has no concern that matches the reviewed files")
    if verdict == "benign" and any(_contradicts_benign(concern) for concern in verified):
        verdict = "suspicious"
    return AiAssessment(
        verdict=cast(AiVerdict, verdict),
        summary=clean_text(payload.get("summary")),
        concerns=tuple(verified[:AI_MAX_CONCERNS]),
        discarded_concerns=len(raw_concerns) - len(verified),
    )


def clean_text(value: object, max_length: int = AI_MAX_TEXT_LENGTH) -> str:
    """Return one bounded line without control characters.

    Model output can repeat text from a hostile skill, so escape sequences
    must not reach the terminal.
    """
    if not isinstance(value, str):
        return ""
    # The slice bounds the work for oversized answers before characters are filtered.
    printable = "".join(char if char.isprintable() else " " for char in value[: max_length * 4])
    return " ".join(printable.split())[:max_length]


def _load_object(text: str) -> dict[str, object]:
    """Parse one JSON object."""
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise AiResponseError("answer is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise AiResponseError("answer is not a JSON object")
    return payload


def _contradicts_benign(concern: AiConcern) -> bool:
    """Return True for concerns that rule out a benign verdict."""
    return concern.severity == "high" or concern.category == AI_CATEGORY_REVIEWER_MANIPULATION


class _Source:
    """One reviewed file, prepared once for many quote lookups."""

    def __init__(self, file: BundledFile) -> None:
        """Store the file; its text is prepared on first use."""
        self.path = file.path
        self._file = file

    def find_line(self, quote: str) -> int | None:
        """Return the 1-based line where *quote* starts, ignoring differences in whitespace."""
        words = " ".join(quote[:AI_MAX_QUOTE_LENGTH].split())
        if len(quote) > AI_MAX_QUOTE_LENGTH or len(words) < AI_MIN_QUOTE_LENGTH:
            return None
        text, offsets, numbers = self._index
        position = text.find(words)
        return numbers[bisect_right(offsets, position) - 1] if position >= 0 else None

    @cached_property
    def _index(self) -> tuple[str, list[int], list[int]]:
        """Return the text with single spaces, and the offset and number of each line that is not blank."""
        parts: list[str] = []
        offsets: list[int] = []
        numbers: list[int] = []
        offset = 0
        for number, line in enumerate(self._file.text.splitlines(), start=1):
            if words := " ".join(line.split()):
                parts.append(words)
                offsets.append(offset)
                numbers.append(number)
                offset += len(words) + 1
        return " ".join(parts), offsets, numbers


def _severity_rank(raw: object) -> int:
    """Return the rank of a raw concern, or -1 when it has no valid severity."""
    severity = raw.get("severity") if isinstance(raw, dict) else None
    return AI_CONCERN_SEVERITIES.index(cast(Severity, severity)) if severity in AI_CONCERN_SEVERITIES else -1


def _verify_concern(raw: object, sources: dict[str, _Source]) -> AiConcern | None:
    """Return the concern when it is well formed and its quote exists."""
    if not isinstance(raw, dict):
        return None
    category, severity, path, quote = (raw.get(key) for key in ("category", "severity", "file", "quote"))
    if category not in AI_CONCERN_CATEGORIES or severity not in AI_CONCERN_SEVERITIES:
        return None
    if not isinstance(path, str) or not isinstance(quote, str):
        return None
    source = sources.get(path) or sources.get(PurePosixPath(path).as_posix())
    line = source.find_line(quote) if source is not None else None
    if source is None or line is None:
        return None
    return AiConcern(
        category=category,
        severity=cast(Severity, severity),
        path=source.path,
        line=line,
        quote=clean_text(quote),
        explanation=clean_text(raw.get("explanation")),
    )
