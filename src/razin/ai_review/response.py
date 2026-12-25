"""Validate model answers and check their evidence against the reviewed files."""

from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import cast

from razin.constants.ai_review import (
    AI_CATEGORY_REVIEWER_MANIPULATION,
    AI_CONCERN_CATEGORIES,
    AI_CONCERN_SEVERITIES,
    AI_MAX_CONCERNS,
    AI_MAX_TEXT_LENGTH,
    AI_MIN_QUOTE_LENGTH,
    AI_VERDICT_RANK,
)
from razin.exceptions import AiResponseError
from razin.model.ai_review import AiAssessment, AiConcern, SkillBundle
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

    files = {file.path: file.text for file in bundle.files}
    verified = [concern for raw in raw_concerns if (concern := _verify_concern(raw, files)) is not None]
    if verdict != "benign" and not verified:
        raise AiResponseError(f"{verdict} verdict has no concern that matches the reviewed files")
    if verdict == "benign" and any(_contradicts_benign(concern) for concern in verified):
        verdict = "suspicious"
    verified.sort(key=lambda concern: -AI_CONCERN_SEVERITIES.index(concern.severity))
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


def _verify_concern(raw: object, files: dict[str, str]) -> AiConcern | None:
    """Return the concern when it is well formed and its quote exists."""
    if not isinstance(raw, dict):
        return None
    category, severity, path, quote = (raw.get(key) for key in ("category", "severity", "file", "quote"))
    if category not in AI_CONCERN_CATEGORIES or severity not in AI_CONCERN_SEVERITIES:
        return None
    if not isinstance(path, str) or not isinstance(quote, str):
        return None
    path = PurePosixPath(path).as_posix()
    line = _find_quote(files.get(path, ""), quote)
    if line is None:
        return None
    return AiConcern(
        category=category,
        severity=cast(Severity, severity),
        path=path,
        line=line,
        quote=clean_text(quote),
        explanation=clean_text(raw.get("explanation")),
    )


def _find_quote(text: str, quote: str) -> int | None:
    """Return the 1-based line where *quote* starts, ignoring differences in whitespace."""
    words = quote.split()
    if len("".join(words)) < AI_MIN_QUOTE_LENGTH:
        return None
    lines = [" ".join(line.split()) for line in text.splitlines()]
    position = " ".join(lines).find(" ".join(words))
    if position < 0:
        return _find_across_blank_lines(lines, " ".join(words))
    for number, line in enumerate(lines, start=1):
        if position <= len(line):
            return number
        position -= len(line) + 1
    return None


def _find_across_blank_lines(lines: list[str], quote: str) -> int | None:
    """Return the start line of a quote that spans blank lines."""
    numbered = [(number, line) for number, line in enumerate(lines, start=1) if line]
    position = " ".join(line for _, line in numbered).find(quote)
    if position < 0:
        return None
    for number, line in numbered:
        if position <= len(line):
            return number
        position -= len(line) + 1
    return None
