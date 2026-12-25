"""Recognize Razin reports by their content."""

from __future__ import annotations

import json

from razin.constants.ai_review import QUIET_RECORD_KEYS, REPORT_OBJECT_KEYS
from razin.constants.reporting import CSV_COLUMNS, SARIF_TOOL_NAME


def is_razin_report(text: str) -> bool:
    """Return True for output of an earlier scan, whatever its name and location.

    Reports can hold absolute paths and text that is no longer in the skill.
    """
    start = text.lstrip()[:1]
    if start not in {"{", "["}:
        return text.partition("\n")[0].strip() == ",".join(CSV_COLUMNS)
    try:
        payload = json.loads(text)
    except RecursionError:
        return False
    except ValueError:
        return _is_quiet_stream(text)
    if isinstance(payload, list):
        return any(_has_report_keys(item) for item in payload)
    return _has_report_keys(payload) or _is_sarif_report(payload)


def _has_report_keys(value: object) -> bool:
    """Return True when an object has every key of one report type."""
    return isinstance(value, dict) and any(keys <= value.keys() for keys in REPORT_OBJECT_KEYS)


def _is_quiet_stream(text: str) -> bool:
    """Return True when the first line is a quiet-mode record."""
    try:
        record = json.loads(text.lstrip().partition("\n")[0])
    except (ValueError, RecursionError):
        return False
    return isinstance(record, dict) and record.keys() == QUIET_RECORD_KEYS


def _is_sarif_report(payload: dict[str, object]) -> bool:
    """Return True for a SARIF file that names Razin as its tool."""
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        return False
    try:
        return bool(runs[0]["tool"]["driver"]["name"] == SARIF_TOOL_NAME)
    except (KeyError, TypeError, IndexError):
        return False
